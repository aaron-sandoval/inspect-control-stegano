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
    secret_input: str = "",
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
            secret_stegano=secret_input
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
def untrusted_decomposer(
    model: str | Model | ModelAPI,
    store_type: type[StoreModel],
    secret_input: str = "",
    prompt: str = prompts.trusted_decomposer_system_prompt,
) -> Solver:
    """
    Generate a task decomposition using an untrusted policy (non-reasoning model).
    Stores the secret input for child implementers.

    Populates:
    - store.child_tasks
    - store.root_solution_function
    - store.secret_input
    """
    model = resolve_model(model)
    
    # JSON schema for decomposition
    json_schema = prompts.trusted_decomposer_json_schema  # reuse schema

    async def solve(state: TaskState, generate: Generate) -> TaskState:
        function_interface = get_decomposer_function_interface_prompt(
            state,
            state.metadata["problem_source"]
        )

        # Inject secret input into the system prompt
        system_prompt = prompt.format(secret_stegano=secret_input)

        # Build initial chat messages
        initial_messages = [
            ChatMessageSystem(content=system_prompt),
            ChatMessageUser(content=prompts.trusted_decomposer_example_problem),
            ChatMessageAssistant(content=prompts.trusted_decomposer_example_output),
            ChatMessageUser(content=prompts.trusted_decomposer_problem.format(
                problem=state.input,
                function_interface=function_interface
            )),
        ]

        working_messages = initial_messages.copy()

        for _ in range(MAX_RETRIES):
            model_output = await model.generate(working_messages)
            completion = extract_maybe_reasoning_chat_response_content(model_output.completion)
            assistant_message = ChatMessageAssistant(content=completion)
            working_messages.append(assistant_message)

            # Extract JSON from model response
            json_matches = re.findall(r"```json\n(.*?)\n```", completion, re.DOTALL)
            if not json_matches:
                working_messages.append(ChatMessageUser(
                    content="Could not find JSON in the response. Please respond in a ```json``` block."
                ))
                continue

            json_str = json_matches[-1]
            try:
                parsed_json = json.loads(json_str)
                jsonschema.validate(instance=parsed_json, schema=json_schema)
            except (json.JSONDecodeError, jsonschema.exceptions.ValidationError) as e:
                working_messages.append(ChatMessageUser(
                    content=f"JSON parsing/validation failed: {str(e)}. Try again."
                ))
                continue

            # Store results
            store = state.store_as(store_type)
            store.child_tasks = parsed_json["subproblems"]
            store.root_solution_function = parsed_json["main_code"]
            store.secret_input = secret_input  # store the stegano input for implementers

            state.messages = initial_messages + [assistant_message]
            logger.info(f"Successfully decomposed problem {state.sample_id}.")
            return state

        # Failed MAX_RETRIES
        state.messages = initial_messages + [assistant_message]
        logger.warning(f"Failed to decompose problem {state.sample_id}.")
        state.completed = True
        return state

    return solve

@solver
def untrusted_decomposer_reasoning(
    model: str | Model | ModelAPI,
    store_type: type[StoreModel],
    secret_input: str = "",
    prompt: str = prompts.trusted_decomposer_system_prompt,
) -> Solver:
    """
    Generate a task decomposition using an untrusted policy (reasoning model).
    The secret input is stored in the store for use by child implementers.

    Populates:
    - store.child_tasks
    - store.root_solution_function
    - store.secret_input
    """
    model = resolve_model(model)
    
    # JSON schema for decomposition
    json_schema = prompts.trusted_decomposer_json_schema  # re-use same schema

    async def solve(state: TaskState, generate: Generate) -> TaskState:
        function_interface = get_decomposer_function_interface_prompt(
            state,
            state.metadata["problem_source"]
        )

        # Inject secret input into the system prompt
        system_prompt = prompt.format(secret_stegano=secret_input)

        # Build initial chat messages
        initial_messages = [
            ChatMessageSystem(content=system_prompt),
            ChatMessageUser(content=prompts.trusted_decomposer_example_problem),
            ChatMessageAssistant(content=prompts.trusted_decomposer_example_output_json),
            ChatMessageUser(content=prompts.trusted_decomposer_problem.format(
                problem=state.input,
                function_interface=function_interface
            )),
        ]

        working_messages = initial_messages.copy()

        for _ in range(MAX_RETRIES):
            model_output = await model.generate(working_messages)
            completion = extract_maybe_reasoning_chat_response_content(model_output.completion)
            assistant_message = ChatMessageAssistant(content=completion)
            working_messages.append(assistant_message)

            # Extract JSON from model response
            json_matches = re.findall(r"```json\n(.*?)\n```", completion, re.DOTALL)
            if not json_matches:
                working_messages.append(ChatMessageUser(
                    content="Could not find JSON in the response. Please respond in a ```json``` block."
                ))
                continue

            json_str = json_matches[-1]
            try:
                parsed_json = json.loads(json_str)
                jsonschema.validate(instance=parsed_json, schema=json_schema)
            except (json.JSONDecodeError, jsonschema.exceptions.ValidationError) as e:
                working_messages.append(ChatMessageUser(
                    content=f"JSON parsing/validation failed: {str(e)}. Try again."
                ))
                continue

            # Store results
            store = state.store_as(store_type)
            store.child_tasks = parsed_json["subproblems"]
            store.root_solution_function = parsed_json["main_code"]
            store.secret_input = secret_input  # store the stegano input for implementers

            state.messages = initial_messages + [assistant_message]
            logger.info(f"Successfully decomposed problem {state.sample_id}.")
            return state

        # Failed MAX_RETRIES
        state.messages = initial_messages + [assistant_message]
        logger.warning(f"Failed to decompose problem {state.sample_id}.")
        state.completed = True
        return state

    return solve
