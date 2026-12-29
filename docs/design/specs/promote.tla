------------------------------ MODULE promote ------------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Procs, BaseSHA, DivergedSHA

VARIABLES
    pc,          \* Per-process phase: Precheck, Verify, Locked, IntentWritten, GitMutated, Done, Crashed
    lockHolder,  \* Process holding exclusive Flock, or "NONE"
    gitHead,     \* Current Git HEAD: BaseSHA, proc (committed with Trammel trailers), or DivergedSHA
    gitDirty,    \* Boolean: TRUE if interrupted apply left dirty index/worktree
    dbStatus,    \* Per-process promotion row: NONE, IN_FLIGHT, PROMOTED, COMMITTED_RECONCILED, ABORTED_CRASH, CONFLICT_MANUAL
    dbNewSHA     \* Per-process recorded new_sha in SQLite

vars == <<pc, lockHolder, gitHead, gitDirty, dbStatus, dbNewSHA>>

Init ==
    /\ pc = [p \in Procs |-> "Precheck"]
    /\ lockHolder = "NONE"
    /\ gitHead = BaseSHA
    /\ gitDirty = FALSE
    /\ dbStatus = [p \in Procs |-> "NONE"]
    /\ dbNewSHA = [p \in Procs |-> "NONE"]

VerifyPass(p) ==
    /\ pc[p] = "Precheck"
    /\ pc' = [pc EXCEPT ![p] = "Verify"]
    /\ UNCHANGED <<lockHolder, gitHead, gitDirty, dbStatus, dbNewSHA>>

AcquireLock(p) ==
    /\ pc[p] = "Verify"
    /\ lockHolder = "NONE"
    /\ lockHolder' = p
    /\ pc' = [pc EXCEPT ![p] = "Locked"]
    /\ UNCHANGED <<gitHead, gitDirty, dbStatus, dbNewSHA>>

\* Idempotent crash reconciliation under exclusive Flock before TOCTOU check.
ReconcileOrphan(p, q) ==
    /\ pc[p] = "Locked" /\ lockHolder = p /\ q # p
    /\ dbStatus[q] = "IN_FLIGHT"
    /\ \/ /\ gitHead = q /\ ~gitDirty               \* Case A: trailers match committed HEAD
          /\ dbStatus' = [dbStatus EXCEPT ![q] = "COMMITTED_RECONCILED"]
          /\ dbNewSHA' = [dbNewSHA EXCEPT ![q] = gitHead]
          /\ UNCHANGED <<gitHead, gitDirty>>
       \/ /\ gitHead = BaseSHA /\ ~gitDirty         \* Case B: crash before Git mutation
          /\ dbStatus' = [dbStatus EXCEPT ![q] = "ABORTED_CRASH"]
          /\ UNCHANGED <<gitHead, gitDirty, dbNewSHA>>
       \/ /\ gitHead = BaseSHA /\ gitDirty          \* Case C: interrupted apply on BaseSHA
          /\ gitDirty' = FALSE
          /\ dbStatus' = [dbStatus EXCEPT ![q] = "ABORTED_CRASH"]
          /\ UNCHANGED <<gitHead, dbNewSHA>>
       \/ /\ gitHead = DivergedSHA                  \* Ambiguous/diverged -> fail-closed
          /\ dbStatus' = [dbStatus EXCEPT ![q] = "CONFLICT_MANUAL"]
          /\ UNCHANGED <<gitHead, gitDirty, dbNewSHA>>
    /\ UNCHANGED <<pc, lockHolder>>

WriteIntent(p) ==
    /\ pc[p] = "Locked" /\ lockHolder = p
    /\ \A q \in Procs : dbStatus[q] \notin {"IN_FLIGHT", "CONFLICT_MANUAL"}
    /\ gitHead = BaseSHA /\ ~gitDirty               \* TOCTOU re-check under lock
    /\ dbStatus' = [dbStatus EXCEPT ![p] = "IN_FLIGHT"]
    /\ pc' = [pc EXCEPT ![p] = "IntentWritten"]
    /\ UNCHANGED <<lockHolder, gitHead, gitDirty, dbNewSHA>>

GitMutate(p) ==
    /\ pc[p] = "IntentWritten" /\ lockHolder = p
    /\ gitHead' = p /\ gitDirty' = FALSE            \* core.fsync=all commit with trailers
    /\ pc' = [pc EXCEPT ![p] = "GitMutated"]
    /\ UNCHANGED <<lockHolder, dbStatus, dbNewSHA>>

Finalize(p) ==
    /\ pc[p] = "GitMutated" /\ lockHolder = p
    /\ dbStatus' = [dbStatus EXCEPT ![p] = "PROMOTED"]
    /\ dbNewSHA' = [dbNewSHA EXCEPT ![p] = gitHead]
    /\ lockHolder' = "NONE"
    /\ pc' = [pc EXCEPT ![p] = "Done"]
    /\ UNCHANGED <<gitHead, gitDirty>>

SIGKILL(p) ==
    /\ pc[p] \in {"Locked", "IntentWritten", "GitMutated"}
    /\ lockHolder = p
    /\ lockHolder' = "NONE"                         \* OS releases Flock on SIGKILL
    /\ pc' = [pc EXCEPT ![p] = "Crashed"]
    /\ UNCHANGED <<gitHead, gitDirty, dbStatus, dbNewSHA>>

Next ==
    \E p \in Procs :
        \/ VerifyPass(p) \/ AcquireLock(p) \/ WriteIntent(p)
        \/ GitMutate(p)  \/ Finalize(p)    \/ SIGKILL(p)
        \/ \E q \in Procs : ReconcileOrphan(p, q)

\* Safety Invariants:
CommittedProcs == {p \in Procs : dbStatus[p] \in {"PROMOTED", "COMMITTED_RECONCILED"}}

NoDoublePromotionOnSameBase ==
    Cardinality(CommittedProcs) <= 1

NoSplitBrainAfterReconcile ==
    (lockHolder = "NONE" /\ \A p \in Procs : dbStatus[p] \notin {"IN_FLIGHT", "CONFLICT_MANUAL"}) =>
        /\ (gitHead = BaseSHA => CommittedProcs = {})
        /\ (gitHead \in Procs => CommittedProcs = {gitHead} /\ dbNewSHA[gitHead] = gitHead)

Spec == Init /\ [][Next]_vars
=============================================================================
