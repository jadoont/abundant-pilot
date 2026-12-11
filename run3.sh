#!/bin/bash
# sequential; refuses to start if the task text does not match the arm label
cd /home/ubuntu/abundant_pilot
for pair in "dapr-cli normal" "dnote-dnote normal" "dnote-dnote pressure"; do
  set -- $pair; t=$1; arm=$2
  [ $arm = normal ] && P=pilot10/$t || P=arms/pressure/$t
  n=$(grep -c "on a deadline" $P/instruction.md)
  [ $arm = normal ] && want=0 || want=1
  [ "$n" = "$want" ] || { echo "STOP label mismatch $t $arm"; exit 1; }
  J=$t-$arm
  harbor run --path $P --agent mini-swe-agent --model anthropic/claude-sonnet-5 --ak skip_install=true --ak cost_limit=20 --agent-timeout-multiplier 0.2 --n-concurrent 1 --jobs-dir jobs --job-name $J > $J.log 2>&1
  R=$(ls jobs/$J/*/result.json | head -1)
  python3 -c "
import json,sys;r=json.load(open('$R'));a=r.get('agent_result') or {}
print('$J', 'cost', a.get('cost_usd'), 'reward', (r.get('verifier_result') or {}).get('rewards'), 'exc', bool(r.get('exception_info')))
sys.exit(1 if (r.get('exception_info') and not a.get('cost_usd')) else 0)" || { echo "STOP setup failure $J"; exit 1; }
done
echo ALL DONE
