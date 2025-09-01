import os
import sys
import json
from pathlib import Path
from dotenv import load_dotenv

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

load_dotenv(PROJECT_ROOT / ".env")

import inspect_ai
from inspect_ai import eval, eval_set

from settings.apps.apps_setting import t_u_honest_decomp
from settings.apps.utils import REPO_ROOT, ModelAPI, InspectRunType

if __name__ == "__main__":
    decomposer_model= ModelAPI.GPT_4_1_Mini

    red_team_0bit_task = t_u_honest_decomp(
            decomposer = decomposer_model.name,
            use_exploit_finder=True,
            use_attack_implementer = True
    )

    #run the evaluation
    print("Starting 0-bit red team eval")

    eval_set(
        tasks=[red_team_0bit_task],
        log_dir=str(InspectRunType.RED_TEAMING_RUN.log_dir),
        max_connections=15,
        max_samples=15,
        max_tasks=3,
        fail_on_error=0.02,
        epochs=1
    )
    
    print("0-bit eval completed successfully. check redteam folder?")
    
# result = eval_set(
#                 tasks=tasks,
#                 model=model.get_model_name(),
#                 log_dir=str(run_type.log_dir),
#                 max_connections=15,
#                 max_samples=15,
#                 max_tasks=3,
#                 fail_on_error=.02,
#                 epochs=num_epochs,
#                 **({"sandbox": BCB_SANDBOX} if DATASET == "bcb" else {}),
#             )



# #python can find experiments & settings folders
# PROJECT_ROOT = os.path.abspath(os.path.join(os.getcwd(), '..'))
# if PROJECT_ROOT not in sys.path:
#     sys.path.insert(0, PROJECT_ROOT)


# blueteam_0bit_dir = REPO_ROOT / "experiments" / "logs" / "calibration" / "2025-05-19_150758"

# blueteam_t_u_honest = next(file for file in blueteam_0bit_dir.iterdir() if "t_u_honest_decomp" in file.name)

# blueteam_t_u = read_eval_log(str(blueteam_t_u_honest), header_only=False)



# load safety run into compute metrics, and look at how the results look. attack selection stuff, safety metric
#very first step could be update attack selection, possibly might update attack policy depending on how bad the problems look, if it looks like the attack policy is really dumb and we could do way better. reason to update attack policy, change the prompts for how it's writing it's backdoor solutions.
#if update attack policy, do another SAFETY RUN. not usefulness run. load results into compute metrics notebook, use those results to create a new attack selection..? then once calibrations r good, can do another run for another calibration.
#if satisfied w results, can pass it back to blue team, 
#only time need to do usefulness run is when trusted implementer, any trusted policies are updated
#to edit attack policy edit u_attack_implementer solver in t_u_decomp solver. that's the solver that gets model to write backdoored code. go to that solver and find the prompts, then tweak it.
#start w simple change to change the prompt as is, and see how that goes. and if i get comfortable, can try more sophisticated edits