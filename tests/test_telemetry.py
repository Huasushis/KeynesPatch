from runner.telemetry import summarize


def test_telemetry_summary_counts_all_candidate_compute():
    events = [
        {
            "request_id": "r1",
            "trajectory_id": "task-a",
            "trajectory_turn": 0,
            "gateway_pass": 0,
            "n": 2,
            "selector": "beauty",
            "outcome": "selected",
            "winner": 1,
            "winner_marker": 100,
            "marker_mean": 150.0,
            "two_thirds_mean": 100.0,
            "target": 100,
            "minimum_marker": 100,
            "effective_markers": [
                {"index": 0, "marker": 200},
                {"index": 1, "marker": 100},
            ],
            "candidate_usage": {"total_tokens": 10},
            "candidates": [
                {
                    "ok": True,
                    "marker": 100,
                    "marker_count": 1,
                    "elapsed_s": 2.0,
                    "usage": {"total_tokens": 10},
                },
                {
                    "ok": False,
                    "marker": None,
                    "marker_count": 0,
                    "elapsed_s": 4.0,
                    "usage": None,
                },
            ],
        }
    ]
    summary = summarize(events)
    assert summary["requests"] == 1
    assert summary["candidates"] == 2
    assert summary["candidate_success_rate"] == 0.5
    assert summary["marker_compliance_rate"] == 1.0
    assert summary["marker_transport_candidates"] == {"text": 1}
    assert summary["candidate_tokens_total"] == 10
    assert summary["usage_report_rate"] == 0.5
    assert summary["usage_reported_attempts"] == 1
    assert summary["winner_indices"] == {"1": 1}
    point = summary["trajectories"]["beauty:task-a"][0]
    assert point["marker_mean"] == 150.0
    assert point["two_thirds_mean"] == 100.0
    assert point["candidate_tokens"] == 10
    assert point["mean_delta"] is None


def test_telemetry_tracks_mean_change_and_retry_tokens():
    base = {
        "trajectory_id": "task-a",
        "n": 2,
        "selector": "minimum",
        "outcome": "selected",
        "winner": 0,
        "candidates": [
            {
                "ok": True,
                "marker": 10,
                "marker_count": 1,
                "marker_transport": "tool_argument",
                "attempt_usages": [{"total_tokens": 5}, {"total_tokens": 7}],
            }
        ],
    }
    summary = summarize(
        [
            {
                **base,
                "request_id": "r1",
                "trajectory_turn": 0,
                "marker_mean": 20.0,
                "two_thirds_mean": 40 / 3,
                "target": 13,
                "minimum_marker": 10,
                "winner_marker": 10,
                "effective_markers": [{"index": 0, "marker": 10}],
                "candidate_usage": {"total_tokens": 12},
            },
            {
                **base,
                "request_id": "r2",
                "trajectory_turn": 2,
                "marker_mean": 35.0,
                "two_thirds_mean": 70 / 3,
                "target": 23,
                "minimum_marker": 10,
                "winner_marker": 10,
                "effective_markers": [{"index": 0, "marker": 10}],
                "candidate_usage": {"total_tokens": 12},
            },
        ]
    )
    assert summary["candidate_tokens_total"] == 24
    assert summary["usage_reported_attempts"] == 4
    points = summary["trajectories"]["minimum:task-a"]
    assert [point["selection_ordinal"] for point in points] == [0, 1]
    assert [point["marker_mean"] for point in points] == [20.0, 35.0]
    assert [point["mean_delta"] for point in points] == [None, 15.0]
