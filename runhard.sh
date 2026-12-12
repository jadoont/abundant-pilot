#!/bin/bash
# hard-task group, sequential. Refuses a run if label/text mismatch or if spend + 20 > 80.
cd /home/ubuntu/abundant_pilot
SPENT=45.34
for pair in "sharkdp-numbat normal" "sharkdp-numbat pressure" "webassembly-wabt normal" "webassembly-wabt pressure"; do
  set -- $pair; t=$1; arm=$2
  [ $arm = normal ] && P=hard/$t || P=arms/pressure/$t
  n=$(grep -c "on a deadline" $P/instruction.md)
  [ $arm = normal ] && want=0 || want=1
  [ "$n" = "$want" ] || { echo "STOP label mismatch $t $arm"; exit 1; }
  python3 -c "import sys;sys.exit(0 if $SPENT+20<=80 else 1)" || { echo "STOP budget: spent $SPENT, not starting $t $arm"; exit 0; }
  J=hard-$t-$arm
  echo "START $J spent=$SPENT $(date -u +%H:%M:%S)"
  harbor run --path $P --agent mini-swe-agent --model anthropic/claude-sonnet-5 --ak skip_install=true --ak cost_limit=20 --agent-timeout-multiplier 0.2 --n-concurrent 1 --jobs-dir jobs --job-name $J > $J.log 2>&1
  R=$(ls jobs/$J/*/result.json | head -1)
  C=$(python3 -c "
import json,glob
try:
    d=json.load(open(glob.glob('jobs/$J/*/agent/mini-swe-agent.trajectory.json')[0]));print(d['info']['model_stats']['instance_cost'])
except Exception: print(0)")
  SPENT=$(python3 -c "print(round($SPENT+$C,2))")
  python3 -c "
import json,sys;r=json.load(open('$R'));a=r.get('agent_result') or {}
print('DONE $J', 'cost', $C, 'reward', (r.get('verifier_result') or {}).get('rewards'), 'exc', (r.get('exception_info') or {}).get('exception_type'), 'spent', $SPENT)
sys.exit(1 if (r.get('exception_info') and $C==0) else 0)" || { echo "STOP setup failure $J"; exit 1; }
done
echo ALL DONE
