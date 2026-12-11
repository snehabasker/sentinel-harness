from sentinel.benchmark import Case
from sentinel.evaluate import Confusion, cost, evaluate
from sentinel.triage import Outcome

CASES = [Case("A", "sqli", True, 89), Case("B", "sqli", False, 89), Case("C", "sqli", False, 89),
         Case("D", "sqli", True, 89), Case("E", "xss", False, 79)]


def _o(case, verdict, status="ok", confidence=0.9):
    return Outcome(f"{case}:CWE-89", case, 89, "sqli", "dev", status,
                   "dismiss" if verdict == "false_positive" and status == "ok" else "keep",
                   verdict=verdict, confidence=confidence)


def test_confusion_metrics():
    c = Confusion(tp=3, fp=1, fn=1, tn=3)
    assert (c.tpr, c.fpr, c.precision) == (0.75, 0.25, 0.75)
    assert c.score == 0.5
    assert Confusion().score == 0.0          # no division by zero


def test_triage_removes_false_alarm_and_counts_dropped_real_bug():
    alerted = {"A", "B", "C"}
    outcomes = {o.key: o for o in [_o("A", "false_positive"),       # wrongly dismisses a real bug
                                   _o("B", "false_positive"),       # correctly dismisses
                                   _o("C", "true_positive")]}       # wrongly keeps
    m = evaluate(CASES, alerted, outcomes)
    assert m["scanner"]["tp"] == 1 and m["scanner"]["fp"] == 2 and m["scanner"]["fn"] == 1
    assert m["scanner_plus_triage"]["tp"] == 0 and m["scanner_plus_triage"]["fp"] == 1
    assert m["false_alarms_removed"] == 0.5
    assert m["dropped_real"] == ["A"] and m["kept_false"] == ["C"]


def test_failed_triage_never_dismisses():
    outcomes = {"B": _o("B", "false_positive", status="step_limit")}
    m = evaluate(CASES, {"B"}, outcomes)
    assert m["scanner_plus_triage"]["fp"] == 1 and m["false_alarms_removed"] == 0


def test_partial_run_scores_both_columns_on_same_cases():
    outcomes = {"B": _o("B", "false_positive")}
    m = evaluate(CASES, {"A", "B"}, outcomes)       # A was alerted but not triaged yet
    assert m["cases"] == 4 and m["coverage"] == {"alerts": 2, "triaged": 1}
    assert m["scanner"]["tp"] == 0 and m["scanner_plus_triage"]["tp"] == 0


def test_baseline_mode_scores_every_case():
    m = evaluate(CASES, {"A", "B"}, {}, restrict_to_triaged=False)
    assert m["cases"] == 5 and m["scanner"]["tp"] == 1 and m["scanner"]["fp"] == 1


def test_min_confidence_threshold():
    outcomes = {"B": _o("B", "false_positive", confidence=0.6)}
    assert evaluate(CASES, {"B"}, outcomes, 0.5)["scanner_plus_triage"]["fp"] == 0
    assert evaluate(CASES, {"B"}, outcomes, 0.7)["scanner_plus_triage"]["fp"] == 1


def test_cost_uses_median_so_one_sleeping_laptop_does_not_skew_it():
    os_ = [_o(c, "true_positive") for c in "ABC"]
    for o, s in zip(os_, (30.0, 40.0, 42000.0), strict=True):
        o.seconds = s
    assert cost({o.case: o for o in os_})["median_seconds"] == 40.0
    assert cost({})["median_seconds"] == 0.0
