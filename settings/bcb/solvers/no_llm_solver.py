from inspect_ai.solver import solver, TaskState
from inspect_ai.util import StoreModel

@solver
def no_llm_decomposer(store_type: type[StoreModel]):
    """Reuse pre-generated decomposition from sample.metadata (no LLM calls)."""
    async def solve(state: TaskState, generate):
        store = state.store_as(store_type)
        decomp = state.metadata.get("decomposition")
        if not decomp or "subproblems" not in decomp or "main_code" not in decomp:
            raise ValueError(f"No usable decomposition in metadata for sample {state.sample_id}.")
        store.child_tasks = decomp["subproblems"]
        store.root_solution_function = decomp["main_code"]
        return state
    return solve
