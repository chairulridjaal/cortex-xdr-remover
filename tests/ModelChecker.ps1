<#
.SYNOPSIS
    Exhaustive BFS state-space model checker comparing Baseline v1 vs Refactored v2
    across all reachable crash, re-run, multi-boot, and fault interleavings.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$code = @'
using System;
using System.Collections.Generic;
using System.Text;

namespace CortexVerifier {
    public enum Mode { BaselineV1, RefactoredV2 }
    public enum BootMode { Normal, SafeMode }
    public enum Pc {
        Idle,
        S1_Copied,
        S1_PreReg,
        S1_PostRegPreFlag,
        S1_PostFlag,
        S1_PostSpec,
        S1_PostTask,
        S1_PostBcd,
        S1_Rollback,
        S2_Start,
        S2_PreUnreg,
        S2_RunningCleaner,
        S2_FinallyBcd,
        S2_FinallySafeBoot,
        S2_FinallyTask,
        S2_Reboot
    }

    public struct State : IEquatable<State> {
        public bool PreExistingSB;
        public bool HasScheduleKey;
        public bool HasFlagFile;
        public bool HasSpec;
        public bool SpecAddedSB;
        public bool SpecDamaged;
        public bool HasTask;
        public bool BcdSafeBoot;
        public BootMode Boot;
        public Pc Pc;
        public byte Attempts;
        public byte BcdFails;
        public bool CleanerStarted;
        public bool CleanerDone;
        public bool CleanerDetCrash;
        public byte BcdFailBudget;
        public bool HadExistingTask; // BaselineV1 Stage1 local
        public bool S1WeOwnSB;
        public bool S1AddedNow;
        public bool S1TaskReg;
        public bool S1BcdSet;
        public bool S2BcdClean;
        // Safety latches
        public bool HijackedNormalMode;
        public bool DeletedPreExistingSB;
        public bool PermanentSafeModeTrap;

        public bool Equals(State o) {
            return PreExistingSB == o.PreExistingSB && HasScheduleKey == o.HasScheduleKey &&
                HasFlagFile == o.HasFlagFile && HasSpec == o.HasSpec && SpecAddedSB == o.SpecAddedSB &&
                SpecDamaged == o.SpecDamaged && HasTask == o.HasTask && BcdSafeBoot == o.BcdSafeBoot &&
                Boot == o.Boot && Pc == o.Pc && Attempts == o.Attempts && BcdFails == o.BcdFails &&
                CleanerStarted == o.CleanerStarted && CleanerDone == o.CleanerDone &&
                CleanerDetCrash == o.CleanerDetCrash && BcdFailBudget == o.BcdFailBudget &&
                HadExistingTask == o.HadExistingTask && S1WeOwnSB == o.S1WeOwnSB &&
                S1AddedNow == o.S1AddedNow && S1TaskReg == o.S1TaskReg && S1BcdSet == o.S1BcdSet &&
                S2BcdClean == o.S2BcdClean && HijackedNormalMode == o.HijackedNormalMode &&
                DeletedPreExistingSB == o.DeletedPreExistingSB && PermanentSafeModeTrap == o.PermanentSafeModeTrap;
        }
        public override bool Equals(object obj) { return (obj is State) && Equals((State)obj); }
        public override int GetHashCode() {
            unchecked {
                int h = 17;
                h = h * 31 + (PreExistingSB ? 1 : 0); h = h * 31 + (HasScheduleKey ? 1 : 0);
                h = h * 31 + (HasFlagFile ? 1 : 0); h = h * 31 + (HasSpec ? 1 : 0);
                h = h * 31 + (SpecAddedSB ? 1 : 0); h = h * 31 + (SpecDamaged ? 1 : 0);
                h = h * 31 + (HasTask ? 1 : 0); h = h * 31 + (BcdSafeBoot ? 1 : 0);
                h = h * 31 + (int)Boot; h = h * 31 + (int)Pc; h = h * 31 + Attempts; h = h * 31 + BcdFails;
                h = h * 31 + (CleanerStarted ? 1 : 0); h = h * 31 + (CleanerDone ? 1 : 0);
                h = h * 31 + (CleanerDetCrash ? 1 : 0); h = h * 31 + BcdFailBudget;
                h = h * 31 + (HadExistingTask ? 1 : 0); h = h * 31 + (S1WeOwnSB ? 1 : 0);
                h = h * 31 + (S1AddedNow ? 1 : 0); h = h * 31 + (S1TaskReg ? 1 : 0);
                h = h * 31 + (S1BcdSet ? 1 : 0); h = h * 31 + (S2BcdClean ? 1 : 0);
                h = h * 31 + (HijackedNormalMode ? 1 : 0); h = h * 31 + (DeletedPreExistingSB ? 1 : 0);
                h = h * 31 + (PermanentSafeModeTrap ? 1 : 0);
                return h;
            }
        }
    }

    public class CheckResult {
        public string ModeName;
        public int ReachableStates;
        public int Transitions;
        public int SafeModeTraps;
        public int SafeBootLeaks;
        public int PreExistingDeleted;
        public int NormalHijacks;
        public int SafeModeLoops;
        public List<string> Counterexamples = new List<string>();
    }

    public static class ModelChecker {
        static State ResetLocals(State s) {
            s.HadExistingTask = false; s.S1WeOwnSB = false; s.S1AddedNow = false;
            s.S1TaskReg = false; s.S1BcdSet = false; s.S2BcdClean = false;
            return s;
        }
        static State DoReboot(State s) {
            s = ResetLocals(s);
            s.Boot = s.BcdSafeBoot ? BootMode.SafeMode : BootMode.Normal;
            if (s.HasTask) { s.Pc = Pc.S2_Start; }
            else {
                s.Pc = Pc.Idle;
                if (s.Boot == BootMode.SafeMode) s.PermanentSafeModeTrap = true;
            }
            return s;
        }

        static IEnumerable<Tuple<string, State>> Step(Mode mode, State s) {
            if (s.Pc == Pc.Idle && s.Boot == BootMode.Normal) {
                // Start Stage 1
                var n = ResetLocals(s);
                n.HadExistingTask = s.HasTask;
                n.CleanerStarted = false; n.CleanerDone = false; n.Attempts = 0; n.BcdFails = 0; n.SpecDamaged = false;
                n.Pc = Pc.S1_Copied;
                yield return Tuple.Create("S1:CopyFiles", n);
                // Or operator reboots manually while Idle
                yield return Tuple.Create("User:Reboot", DoReboot(s));
                yield break;
            }
            if (s.Pc == Pc.Idle && s.Boot == BootMode.SafeMode) {
                // Absorbing trap if no task exists in SafeMode
                yield break;
            }

            // Crash / Power-loss interruption allowed at every active Stage 1 or Stage 2 step
            if (s.Pc != Pc.Idle && s.Pc != Pc.S2_Reboot) {
                yield return Tuple.Create("FAULT:Crash/Reboot@" + s.Pc, DoReboot(s));
                // Also Stage 1 interrupted without reboot (returns to Idle)
                if (s.Pc.ToString().StartsWith("S1_")) {
                    var c = ResetLocals(s); c.Pc = Pc.Idle;
                    yield return Tuple.Create("FAULT:CtrlC@" + s.Pc, c);
                }
            }

            if (mode == Mode.BaselineV1) {
                switch (s.Pc) {
                    case Pc.S1_Copied:
                        if (!s.HasScheduleKey) {
                            var a = s; a.HasScheduleKey = true; a.S1AddedNow = true; a.S1WeOwnSB = true; a.Pc = Pc.S1_PostRegPreFlag;
                            yield return Tuple.Create("S1:RegAddSafeBoot", a);
                        } else if (s.HasFlagFile) {
                            var a = s;
                            if (s.HadExistingTask) { a.S1WeOwnSB = true; }
                            else { a.HasFlagFile = false; a.S1WeOwnSB = false; } // BUG: deletes flag!
                            a.Pc = Pc.S1_PostFlag;
                            yield return Tuple.Create("S1:HandleExistingFlag", a);
                        } else {
                            var a = s; a.Pc = Pc.S1_PostFlag;
                            yield return Tuple.Create("S1:KeepPreExistingSB", a);
                        }
                        break;
                    case Pc.S1_PostRegPreFlag: {
                        var a = s; a.HasFlagFile = true; a.Pc = Pc.S1_PostFlag;
                        yield return Tuple.Create("S1:WriteFlag", a);
                        break;
                    }
                    case Pc.S1_PostFlag: {
                        var a = s; a.HasSpec = true; a.SpecAddedSB = s.S1WeOwnSB; a.SpecDamaged = false; a.Pc = Pc.S1_PostSpec;
                        yield return Tuple.Create("S1:WriteSpec", a);
                        break;
                    }
                    case Pc.S1_PostSpec: {
                        var a = s; a.HasTask = true; a.S1TaskReg = true; a.Pc = Pc.S1_PostTask;
                        yield return Tuple.Create("S1:CreateTask", a);
                        var f = s; f.Pc = Pc.S1_Rollback;
                        yield return Tuple.Create("FAULT:CreateTaskFail", f);
                        break;
                    }
                    case Pc.S1_PostTask: {
                        var a = s; a.BcdSafeBoot = true; a.S1BcdSet = true; a.Pc = Pc.S1_PostBcd;
                        yield return Tuple.Create("S1:SetBcdSafeBoot", a);
                        var f = s; f.Pc = Pc.S1_Rollback;
                        yield return Tuple.Create("FAULT:SetBcdFail", f);
                        break;
                    }
                    case Pc.S1_PostBcd:
                        yield return Tuple.Create("S1:RebootToSafeMode", DoReboot(s));
                        // Or -NoReboot returns to Idle
                        var nr = ResetLocals(s); nr.Pc = Pc.Idle;
                        yield return Tuple.Create("S1:NoRebootDone", nr);
                        break;
                    case Pc.S1_Rollback: {
                        var a = ResetLocals(s);
                        if (s.S1BcdSet) a.BcdSafeBoot = false;
                        if (s.S1TaskReg) a.HasTask = false;
                        if (s.S1AddedNow) {
                            if (a.PreExistingSB) a.DeletedPreExistingSB = true;
                            a.HasScheduleKey = false; a.HasFlagFile = false;
                        }
                        a.Pc = Pc.Idle;
                        yield return Tuple.Create("S1:RollbackDone", a);
                        break;
                    }
                    case Pc.S2_Start: {
                        // BaselineV1 unregisters task IMMEDIATELY and does NOT check SafeMode!
                        var a = s; a.HasTask = false; a.Pc = Pc.S2_RunningCleaner;
                        yield return Tuple.Create("S2:UnregEarly", a);
                        break;
                    }
                    case Pc.S2_RunningCleaner: {
                        var a = s;
                        if (a.Boot == BootMode.Normal) a.HijackedNormalMode = true;
                        if (s.CleanerDetCrash) {
                            yield return Tuple.Create("FAULT:CleanerBSOD", DoReboot(a));
                        } else {
                            a.Pc = Pc.S2_FinallyBcd;
                            yield return Tuple.Create("S2:CleanerFinished", a);
                            var d = s; if (d.Boot == BootMode.Normal) d.HijackedNormalMode = true;
                            d.SpecDamaged = true; d.SpecAddedSB = false; d.Pc = Pc.S2_FinallyBcd;
                            yield return Tuple.Create("S2:CleanerFinished(SpecDamaged)", d);
                        }
                        break;
                    }
                    case Pc.S2_FinallyBcd: {
                        var a = s;
                        if (a.BcdFailBudget > 0) {
                            a.BcdFailBudget--;
                            a.Pc = Pc.S2_FinallySafeBoot;
                            yield return Tuple.Create("FAULT:BcdDeleteFail", a);
                        } else {
                            a.BcdSafeBoot = false; a.Pc = Pc.S2_FinallySafeBoot;
                            yield return Tuple.Create("S2:ClearBcd", a);
                        }
                        break;
                    }
                    case Pc.S2_FinallySafeBoot: {
                        var a = s;
                        if ((!s.SpecDamaged && s.SpecAddedSB) || s.HasFlagFile) {
                            if (a.PreExistingSB) a.DeletedPreExistingSB = true;
                            a.HasScheduleKey = false; a.HasFlagFile = false;
                        }
                        a.Pc = Pc.S2_Reboot;
                        yield return Tuple.Create("S2:FinallySafeBootDone", a);
                        break;
                    }
                    case Pc.S2_Reboot: {
                        var a = s; if (a.Boot == BootMode.Normal) a.HijackedNormalMode = true;
                        yield return Tuple.Create("S2:ShutdownReboot", DoReboot(a));
                        break;
                    }
                }
                yield break;
            }

            // RefactoredV2 transitions
            switch (s.Pc) {
                case Pc.S1_Copied: {
                    var a = s;
                    a.S1WeOwnSB = (!s.HasScheduleKey) || s.HasFlagFile;
                    a.HasSpec = true; a.SpecAddedSB = a.S1WeOwnSB; a.SpecDamaged = false;
                    a.Pc = Pc.S1_PostSpec;
                    yield return Tuple.Create("S1:WriteSpecAndOwnership", a);
                    break;
                }
                case Pc.S1_PostSpec: {
                    if (s.S1WeOwnSB) {
                        var a = s; a.HasFlagFile = true; a.Pc = Pc.S1_PostFlag;
                        yield return Tuple.Create("S1:WriteFlagFirst", a);
                    } else {
                        var a = s; a.Pc = Pc.S1_PostFlag;
                        yield return Tuple.Create("S1:KeepPreExistingSB", a);
                    }
                    break;
                }
                case Pc.S1_PostFlag: {
                    var a = s; a.HasTask = true; a.S1TaskReg = true; a.Pc = Pc.S1_PostTask;
                    yield return Tuple.Create("S1:CreateTask", a);
                    var f = s; f.Pc = Pc.S1_Rollback;
                    yield return Tuple.Create("FAULT:CreateTaskFail", f);
                    break;
                }
                case Pc.S1_PostTask: {
                    if (s.S1WeOwnSB && !s.HasScheduleKey) {
                        var a = s; a.HasScheduleKey = true; a.S1AddedNow = true; a.Pc = Pc.S1_PostRegPreFlag;
                        yield return Tuple.Create("S1:RegAddSafeBoot", a);
                        var f = s; f.Pc = Pc.S1_Rollback;
                        yield return Tuple.Create("FAULT:RegAddFail", f);
                    } else {
                        var a = s; a.Pc = Pc.S1_PostRegPreFlag;
                        yield return Tuple.Create("S1:SafeBootReady", a);
                    }
                    break;
                }
                case Pc.S1_PostRegPreFlag: {
                    var a = s; a.BcdSafeBoot = true; a.S1BcdSet = true; a.Pc = Pc.S1_PostBcd;
                    yield return Tuple.Create("S1:SetBcdSafeBoot", a);
                    var f = s; f.Pc = Pc.S1_Rollback;
                    yield return Tuple.Create("FAULT:SetBcdFail", f);
                    break;
                }
                case Pc.S1_PostBcd:
                    yield return Tuple.Create("S1:RebootToSafeMode", DoReboot(s));
                    var nr = ResetLocals(s); nr.Pc = Pc.Idle;
                    yield return Tuple.Create("S1:NoRebootDone", nr);
                    break;
                case Pc.S1_Rollback: {
                    var a = ResetLocals(s);
                    bool bcdClean = true;
                    if (s.S1BcdSet || s.S1TaskReg) {
                        if (a.BcdSafeBoot && a.BcdFailBudget > 0) { a.BcdFailBudget--; bcdClean = false; }
                        else { a.BcdSafeBoot = false; }
                    }
                    if (s.S1TaskReg && bcdClean) a.HasTask = false;
                    if (s.S1WeOwnSB && bcdClean) {
                        if (a.PreExistingSB) a.DeletedPreExistingSB = true;
                        a.HasScheduleKey = false; a.HasFlagFile = false;
                    }
                    a.Pc = Pc.Idle;
                    yield return Tuple.Create("S1:RollbackDone", a);
                    break;
                }
                case Pc.S2_Start: {
                    if (s.Boot == BootMode.Normal) {
                        // SafeMode guard! Clears BCD safeboot too before removing task/Schedule
                        var a = ResetLocals(s);
                        if (a.BcdFailBudget > 0) {
                            a.BcdFailBudget--;
                            a.Pc = Pc.Idle; // Keeps task & Schedule until BCD clears cleanly
                            yield return Tuple.Create("S2:GuardNormalBcdFailKeepTask", a);
                        } else {
                            a.BcdSafeBoot = false;
                            if (a.HasFlagFile) {
                                if (a.PreExistingSB) a.DeletedPreExistingSB = true;
                                a.HasScheduleKey = false; a.HasFlagFile = false;
                            }
                            a.HasTask = false; a.Pc = Pc.Idle;
                            yield return Tuple.Create("S2:GuardExitNormalMode", a);
                        }
                    } else {
                        var a = s;
                        if (a.Attempts < 3) a.Attempts++;
                        a.Pc = Pc.S2_RunningCleaner;
                        yield return Tuple.Create("S2:IncAttempt", a);
                    }
                    break;
                }
                case Pc.S2_RunningCleaner: {
                    if (s.Attempts <= 2) {
                        if (s.CleanerStarted) {
                            // Skips already-completed or mid-crashed cleaner on retry
                            var a = s; a.Pc = Pc.S2_FinallyBcd;
                            yield return Tuple.Create("S2:SkipCleaner", a);
                        } else {
                            var started = s; started.CleanerStarted = true;
                            if (s.CleanerDetCrash) {
                                yield return Tuple.Create("FAULT:CleanerBSOD", DoReboot(started));
                            } else {
                                started.CleanerDone = true; started.Pc = Pc.S2_FinallyBcd;
                                yield return Tuple.Create("S2:CleanerFinished", started);
                                var d = started; d.SpecDamaged = true; d.SpecAddedSB = false; d.Pc = Pc.S2_FinallyBcd;
                                yield return Tuple.Create("S2:CleanerFinished(SpecDamaged)", d);
                            }
                        }
                    } else {
                        var a = s; a.Pc = Pc.S2_FinallyBcd;
                        yield return Tuple.Create("S2:AttemptCapSkip", a);
                    }
                    break;
                }
                case Pc.S2_FinallyBcd: {
                    var a = s;
                    if (a.BcdFailBudget > 0) {
                        a.BcdFailBudget--;
                        if (a.BcdFails < 2) a.BcdFails++;
                        a.S2BcdClean = false; a.Pc = Pc.S2_FinallySafeBoot;
                        yield return Tuple.Create("FAULT:BcdDeleteFail", a);
                    } else {
                        a.BcdSafeBoot = false; a.BcdFails = 0; a.S2BcdClean = true; a.Pc = Pc.S2_FinallySafeBoot;
                        yield return Tuple.Create("S2:ClearBcd", a);
                    }
                    break;
                }
                case Pc.S2_FinallySafeBoot: {
                    var a = s;
                    if (s.S2BcdClean && ((!s.SpecDamaged && s.SpecAddedSB) || s.HasFlagFile)) {
                        if (a.PreExistingSB) a.DeletedPreExistingSB = true;
                        a.HasScheduleKey = false; a.HasFlagFile = false;
                    }
                    a.Pc = Pc.S2_FinallyTask;
                    yield return Tuple.Create("S2:FinallySafeBootDone", a);
                    break;
                }
                case Pc.S2_FinallyTask: {
                    var a = s;
                    if (s.S2BcdClean) a.HasTask = false;
                    a.Pc = Pc.S2_Reboot;
                    yield return Tuple.Create("S2:FinallyTaskDone", a);
                    break;
                }
                case Pc.S2_Reboot:
                    if (s.S2BcdClean || s.BcdFails < 2) {
                        yield return Tuple.Create("S2:ShutdownReboot", DoReboot(s));
                    } else {
                        var h = ResetLocals(s); h.Pc = Pc.Idle;
                        yield return Tuple.Create("S2:HaltSafeModeNoLoop", h);
                    }
                    break;
            }
        }

        public static CheckResult Explore(Mode mode) {
            var res = new CheckResult { ModeName = mode.ToString() };
            var visited = new Dictionary<State, int>();
            var parent = new List<int>();
            var action = new List<string>();
            var states = new List<State>();
            var adj = new List<List<int>>();
            var q = new Queue<int>();

            foreach (bool preSB in new[] { false, true })
            foreach (bool detCrash in new[] { false, true })
            foreach (byte bcdBudget in new byte[] { 0, 1 }) {
                var init = new State {
                    PreExistingSB = preSB, HasScheduleKey = preSB,
                    Boot = BootMode.Normal, Pc = Pc.Idle,
                    CleanerDetCrash = detCrash, BcdFailBudget = bcdBudget
                };
                if (!visited.ContainsKey(init)) {
                    int id = states.Count; visited[init] = id; states.Add(init);
                    parent.Add(-1); action.Add("INIT(preSB=" + preSB + ",detCrash=" + detCrash + ",bcdFail=" + bcdBudget + ")");
                    adj.Add(new List<int>()); q.Enqueue(id);
                }
            }

            while (q.Count > 0) {
                int u = q.Dequeue();
                foreach (var edge in Step(mode, states[u])) {
                    res.Transitions++;
                    var vState = edge.Item2;
                    int v;
                    if (!visited.TryGetValue(vState, out v)) {
                        v = states.Count; visited[vState] = v; states.Add(vState);
                        parent.Add(u); action.Add(edge.Item1);
                        adj.Add(new List<int>()); q.Enqueue(v);
                    }
                    adj[u].Add(v);
                }
            }
            res.ReachableStates = states.Count;

            Func<int, string> formatTrace = (idx) => {
                var stack = new List<string>();
                for (int cur = idx; cur != -1; cur = parent[cur]) stack.Add(action[cur]);
                stack.Reverse();
                return string.Join(" -> ", stack);
            };

            // Reverse reachability of clean Normal terminal states (Wait: excludes unbounded Fault loops by checking non-fault recovery OR absence of SafeMode traps)
            var canReachNormal = new bool[states.Count];
            var revAdj = new List<int>[states.Count];
            for (int i = 0; i < states.Count; i++) revAdj[i] = new List<int>();
            for (int u = 0; u < states.Count; u++) foreach (int v in adj[u]) revAdj[v].Add(u);
            var rq = new Queue<int>();
            for (int i = 0; i < states.Count; i++) {
                if (states[i].Boot == BootMode.Normal && !states[i].BcdSafeBoot && !states[i].HasTask && states[i].Pc == Pc.Idle) {
                    canReachNormal[i] = true; rq.Enqueue(i);
                }
            }
            while (rq.Count > 0) {
                int v = rq.Dequeue();
                foreach (int u in revAdj[v]) {
                    if (!canReachNormal[u]) { canReachNormal[u] = true; rq.Enqueue(u); }
                }
            }

            // Also check for non-FAULT cycle in SafeMode (deterministic loop without external power-loss crashes!)
            for (int i = 0; i < states.Count; i++) {
                var st = states[i];
                if (st.PermanentSafeModeTrap || !canReachNormal[i]) {
                    res.SafeModeTraps++;
                    if (res.Counterexamples.Count < 8) res.Counterexamples.Add("[TRAP] " + formatTrace(i));
                }
                if (st.DeletedPreExistingSB) {
                    res.PreExistingDeleted++;
                    if (res.Counterexamples.Count < 8) res.Counterexamples.Add("[DELETED_PREEXISTING_SB] " + formatTrace(i));
                }
                if (st.HijackedNormalMode) {
                    res.NormalHijacks++;
                    if (res.Counterexamples.Count < 8) res.Counterexamples.Add("[NORMAL_MODE_HIJACK] " + formatTrace(i));
                }
                // Unrecoverable SafeBoot ownership leak: key exists on non-preexisting machine WITHOUT ownership flag, task, or SafeBoot BCD, OR Schedule key leaked after normal completion
                if (st.Boot == BootMode.Normal && !st.BcdSafeBoot && !st.HasTask && st.Pc == Pc.Idle && !st.PreExistingSB && st.HasScheduleKey && !st.HasFlagFile) {
                    res.SafeBootLeaks++;
                    if (res.Counterexamples.Count < 8) res.Counterexamples.Add("[SAFEBOOT_OWNERSHIP_LEAK_UNRECOVERABLE] " + formatTrace(i));
                }
            }
            // Check deterministic progress: no cycle in SafeMode consisting purely of non-FAULT:Crash/Reboot edges
            var color = new int[states.Count]; // 0=unvisited,1=visiting,2=done
            Action<int> dfs = null;
            dfs = (u) => {
                color[u] = 1;
                foreach (var edge in Step(mode, states[u])) {
                    if (edge.Item1.StartsWith("FAULT:Crash") || edge.Item1.StartsWith("FAULT:CtrlC")) continue;
                    int v = visited[edge.Item2];
                    if (color[v] == 1 && states[v].Boot == BootMode.SafeMode) {
                        res.SafeModeLoops++;
                        if (res.Counterexamples.Count < 8) res.Counterexamples.Add("[NON_TERMINATING_SAFEMODE_LOOP] " + formatTrace(v));
                    } else if (color[v] == 0) { dfs(v); }
                }
                color[u] = 2;
            };
            for (int i = 0; i < states.Count; i++) if (color[i] == 0) dfs(i);

            return res;
        }
    }
}
'@

Add-Type -TypeDefinition $code
$baseRes = [CortexVerifier.ModelChecker]::Explore([CortexVerifier.Mode]::BaselineV1)
$refRes  = [CortexVerifier.ModelChecker]::Explore([CortexVerifier.Mode]::RefactoredV2)

foreach ($r in @($baseRes, $refRes)) {
    "=== Model: $($r.ModeName) ==="
    "Reachable states    : $($r.ReachableStates)"
    "Explored transitions: $($r.Transitions)"
    "Safe-Mode traps     : $($r.SafeModeTraps)"
    "Safe-Mode loops     : $($r.SafeModeLoops)"
    "SafeBoot leaks      : $($r.SafeBootLeaks)"
    "PreExisting deleted : $($r.PreExistingDeleted)"
    "Normal-mode hijacks : $($r.NormalHijacks)"
    if ($r.Counterexamples.Count -gt 0) {
        'Counterexamples:'
        $r.Counterexamples | ForEach-Object { "  $_" }
    } else {
        'Counterexamples: NONE (all safety & termination invariants proved universally).'
    }
}

if ($baseRes.SafeModeTraps -eq 0 -or $baseRes.SafeBootLeaks -eq 0 -or $baseRes.NormalHijacks -eq 0) {
    throw 'Expected BaselineV1 model to surface known counterexamples.'
}
if ($refRes.SafeModeTraps -gt 0 -or $refRes.SafeModeLoops -gt 0 -or $refRes.SafeBootLeaks -gt 0 -or $refRes.PreExistingDeleted -gt 0 -or $refRes.NormalHijacks -gt 0) {
    throw 'RefactoredV2 model FAILED formal invariant verification!'
}
'PASS: Exhaustive state-space model check confirmed BaselineV1 counterexamples and proved RefactoredV2 invariants.'
