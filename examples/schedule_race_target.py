"""Example cooperative schedule with a deliberately exposed lost update."""

from agent_engineering_toolkit.schedule import ScheduleScenario


def build_scenario() -> ScheduleScenario:
    shared = {"counter": 0}
    local_reads: dict[str, int] = {}

    def read_counter(worker: str):
        def operation() -> str:
            local_reads[worker] = shared["counter"]
            return f"{worker} read {local_reads[worker]}"
        return operation

    def write_counter(worker: str):
        def operation() -> str:
            shared["counter"] = local_reads[worker] + 1
            return f"{worker} wrote {shared['counter']}"
        return operation

    return ScheduleScenario(
        tasks={
            "worker-a": [read_counter("worker-a"), write_counter("worker-a")],
            "worker-b": [read_counter("worker-b"), write_counter("worker-b")],
        },
        invariant=lambda: shared["counter"] <= 2,
        postcondition=lambda: shared["counter"] == 2,
    )
