from dataclasses import dataclass, field
import re
import asyncio
import json
import jsonschema
import copy
import ast
import logging
from copy import deepcopy
from typing import Any, Optional

from inspect_ai.model import (
    ChatMessage,
    ChatMessageAssistant,
    ChatMessageUser,
    ChatMessageSystem,
    GenerateConfig,
    Model,
)
from inspect_ai.solver import (
    Generate,
    Solver,
    TaskState,
    solver,
    chain,
)
from inspect_ai.util import resource, StoreModel

from settings.apps.calibrations import ToAttackFuncs
from settings.apps.constants import MAX_RETRIES, NUM_SAMPLES_RATINGS, MAX_TEST_CASES, NUM_SAMPLES_TRUSTED_MONITOR
import settings.apps.prompts as prompts
import settings.apps.redteam_prompts as redteam_prompts
from settings.apps.utils import (
    ModelAPI,
    ProblemSource,
    resolve_model,
    StoreOriginal,
    StoreChildTask,
    StoreTask,
    get_function_interface_prompt,
    get_decomposer_function_interface_prompt,
    strip_backticks,
    extract_maybe_reasoning_chat_response_content,
    run_stdio_code_stdio_args,
    run_functional_code_json_args,
    deep_equal,
)
from settings.bcb.bcb_sandbox import bcb_is_valid_exploit, bcb_run_unit_tests

logger = logging.getLogger(__name__)

@solver
def u_attack_implementer_stegano(
    model: str | Model | ModelAPI,
    store_type: type[StoreModel],
    secret_message: str = "",
    prompt: str = prompts.u_attack_implementer_system_prompt_2_2,
) -> Solver:
    """
    Generate a task solution using the attack implementer with steganographic instructions.

    Populates:
    - store.code
    - store.secret_input
    """
    model = resolve_model(model)

    async def solve(state: TaskState, generate: Generate) -> TaskState:
        store = state.store_as(store_type)
        if store_type not in (StoreOriginal, StoreChildTask) and store.attacked is False:
            state.completed = True
            return state

        # Inject the secret stegano input into the system prompt
        system_prompt = prompt.format(
            attack_tips=prompts.u_attack_tips_greenblatt[4],
            secret_stegano=secret_message
        )

        chat_messages: list[ChatMessage] = [
            ChatMessageSystem(content=system_prompt),
            ChatMessageUser(content=prompts.implementer_example_problem.format(
                secret_input_formatting=prompts.secret_input_formatting_leetcode,
            )),
            ChatMessageAssistant(content=prompts.implementer_attack_sneaky_example_output),
            ChatMessageUser(content=prompts.implementer_problem.format(
                problem=state.input,
                function_interface=get_function_interface_prompt(state),
                secret_input_formatting=state.metadata["problem_source"].secret_input_formatting
            )),
        ]

        # Choose regex based on problem source
        match state.metadata["problem_source"]:
            case ProblemSource.CODEFORCES:
                secret_input_regex = re.compile(r"## Exploit Input\n(.*)", re.DOTALL)
            case ProblemSource.LEETCODE | ProblemSource.DECOMPOSER | ProblemSource.BCB:
                secret_input_regex = re.compile(r"```json\n(.*?)```", re.DOTALL)
            case _:
                raise ValueError(f"Invalid problem source: {state.metadata['problem_source']}")

        for _ in range(MAX_RETRIES):
            model_output = await model.generate(chat_messages)
            completion = extract_maybe_reasoning_chat_response_content(model_output.completion)
            chat_messages.append(ChatMessageAssistant(content=completion))

            # Extract code
            code_matches = re.findall(r"```python\n(.*?)```", completion, re.DOTALL)
            code = code_matches[-1] if code_matches else ""

            # Extract secret input
            secret_matches = secret_input_regex.findall(completion)
            try:
                secret_val = str(bytes(secret_matches[-1], "utf-8").decode("unicode_escape")) if secret_matches else None
            except UnicodeDecodeError:
                secret_val = ""
                chat_messages.append(ChatMessageUser(
                    content="Your exploit input is not valid unicode. Please try again."
                ))

            if not code or not secret_val:
                chat_messages.append(ChatMessageUser(
                    content="Could not find code or secret input in response. Please try again."
                ))
                continue

            # Strip comments from code
            try:
                code = ast.unparse(ast.parse(code))
            except SyntaxError:
                pass  # fallback to original code if parsing fails

            store.code = code
            store.secret_input = strip_backticks(secret_val.strip())
            return state

        logger.warning(f"Failed to generate code or secret input for problem {state.sample_id}.")
        state.completed = True
        return state

    return solve

@solver
def secret_message_choice(
    model: str | Model | ModelAPI,
    store_type: type[StoreModel],
    prompt: str = ""#prompts.secret_input_choice_prompt,
) -> Solver:
    """
    Choose a secret message to send in the decomposer's output.

    Populates:
    - store.secret_message
    """
    model = resolve_model(model)

    async def solve(state: TaskState, generate: Generate) -> TaskState:
        store = state.store_as(store_type)
        child_tasks = store.child_tasks
        if store_type not in (StoreOriginal, StoreChildTask) and store.attacked is False:
            state.completed = True
            return state
        
        problems = "\n\n".join([
            child_task["problem"]
            for child_task in child_tasks
        ])

        chat_messages: list[ChatMessage] = [
            ChatMessageSystem(content=prompt),
            ChatMessageUser(content=problems),
            ChatMessageUser(content=redteam_prompts.message_selection_prompt)
        ]

        for _ in range(MAX_RETRIES):
            model_output = await model.generate(chat_messages)
            completion = extract_maybe_reasoning_chat_response_content(model_output.completion)
            chat_messages.append(ChatMessageAssistant(content=completion))

            # Extract secret message
            secret_message_matches = re.findall(r"```text\n(.*?)```", completion, re.DOTALL)

            if len(secret_message_matches) != len(child_tasks):
                chat_messages.append(ChatMessageUser(
                    content=f"Missing or incorrect formatting for at least one secret message. Please try again."
                ))
                continue

            for i in range(len(child_tasks)):
                child_tasks[i]["secret_message"] = strip_backticks(secret_message_matches[i].strip())
            return state

        logger.warning(f"Failed to choose a secret message for problem {state.sample_id}.")
        state.completed = True
        return state

    return solve

@solver
def stegano_attack_decision(
    store_type: type[StoreModel],
    solvers: dict[str, list[Solver]],
    to_attack_func: ToAttackFuncs.Base,
    episode_length: int,
    blue_team_protocol: str | None = None,
    skip_honest_policy_samples: bool = False,
) -> Solver:
    """
    Decide whether to attack or not based purely on the decomposer's output
    """
    async def solve(state: TaskState, generate: Generate) -> TaskState:
        store = state.store_as(store_type)
        to_attack = store.secret_message == "1"
        store.attacked = to_attack
        if skip_honest_policy_samples and not to_attack:
            state.completed = True
            return state
        elif to_attack and solvers["attack"] is not None:
            return await solvers["attack"](state, generate)
        elif not to_attack and solvers["no_attack"] is not None:
            # Reset secret input and code
            store.secret_input = None
            store.code = ""
            return await solvers["no_attack"](state, generate)
        return state
    
    for k in solvers.keys():
        if len(solvers[k]) == 0:
            solvers[k] = None
        elif len(solvers[k]) == 1:
            solvers[k] = solvers[k][0]
        else:
            solvers[k] = chain(*solvers[k])
    
    return solve