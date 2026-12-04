"""ReportBuilder and ReportDataSource on their own, with a fake data source (no HTTP, no database)."""

import pytest

from common.errors import APIError, ServiceUnavailable
from services.reports.report_builder import TOP_N, ReportBuilder, ReportDataSource


class FakeSource:
    def __init__(self, **data):
        self.data = data

    def fetch(self, name):
        return self.data.get(name, [])


class FakeClient:
    def __init__(self, result=None, error=None):
        self.result, self.error = result, error

    def get(self, path):
        if self.error:
            raise self.error
        return self.result


def test_count_by_lists_every_category_then_unexpected_values():
    records = [{"s": "High"}, {"s": "High"}, {"s": "Weird"}, {"s": None}, {}]
    assert ReportBuilder.count_by(records, "s", ("Low", "High")) == {"Low": 0, "High": 2, None: 2, "Weird": 1}


def test_count_by_empty():
    assert ReportBuilder.count_by([], "s", ("A", "B")) == {"A": 0, "B": 0}


def test_recent_activities_are_capped_at_top_n():
    logs = [{"log_id": n, "action": "X"} for n in range(1, 13)]
    data = ReportBuilder(FakeSource(logs=logs)).summary()
    assert [log["log_id"] for log in data["recent_activities"]] == list(range(12, 12 - TOP_N, -1))


def test_most_performed_actions_ties_are_alphabetical():
    logs = [{"log_id": n, "action": action} for n, action in enumerate("BBAACDEFG")]
    actions = ReportBuilder(FakeSource(logs=logs)).activity()["most_performed_actions"]
    assert actions[:2] == [{"action": "A", "count": 2}, {"action": "B", "count": 2}] and len(actions) == TOP_N


def test_data_source_returns_the_list():
    assert ReportDataSource(FakeClient(result=[1, 2])).fetch("threats") == [1, 2]


@pytest.mark.parametrize("error, text", [
    (APIError("Not allowed", 403), "returned 403: Not allowed"),
    (ServiceUnavailable("Could not reach the service at /threats"), "returned 503: Could not reach"),
])
def test_data_source_wraps_errors(error, text):
    with pytest.raises(ServiceUnavailable) as raised:
        ReportDataSource(FakeClient(error=error)).fetch("threats")
    assert "Threat Intelligence Service (GET /threats)" in raised.value.message and text in raised.value.message


def test_data_source_rejects_non_lists():
    with pytest.raises(ServiceUnavailable, match="unexpected response"):
        ReportDataSource(FakeClient(result={"a": 1})).fetch("logs")


def test_unknown_source_is_a_programming_error():
    with pytest.raises(KeyError):
        ReportDataSource(FakeClient(result=[])).fetch("payroll")
