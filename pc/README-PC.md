# Running SideKick's long experiments and the AWS measurement on your PC (WSL2)

All commands below are typed in your **WSL2 Ubuntu terminal**. Your Windows folder
`C:\Users\MOHIT\sidekick-paper` is `/mnt/c/Users/MOHIT/sidekick-paper` inside WSL2.

## 1. One-time setup (about 5 minutes)

```
cd /mnt/c/Users/MOHIT/sidekick-paper/sidekick
bash pc/setup_wsl.sh
```
It ends with `SideKick environment OK` and prints your core count and RAM.

## 2. Long campaigns (runs for many hours)

Before starting: Windows Settings > System > Power > set "When plugged in, put my device to
sleep after" to **Never** (sleep pauses WSL2). Then:

```
cd /mnt/c/Users/MOHIT/sidekick-paper/sidekick
nohup bash pc/long_runs.sh > /dev/null 2>&1 &
```
The first line of `results-long/progress.log` shows the estimated hours.
You can close the terminal. If the PC restarts, run the same two commands again:
finished campaigns are kept. Keep the PC lightly used; at the very end it measures timing,
and heavy use then adds noise.

Progress: `results-long/progress.log`. Done when it says `ALL DONE`.

## 3. Real AWS Lambda measurement (about 30-60 minutes)

### 3a. Create an access key (AWS console, in your browser)
1. IAM > Policies > Create policy > JSON: paste `pc/aws/iam-policy.json`. Name it `SideKickExperiment`.
2. IAM > Users > Create user `sidekick-experiment` (no console access) and attach `SideKickExperiment`.
3. Open the user > Security credentials > Create access key > "Command Line Interface (CLI)".

### 3b. Configure the CLI in WSL2 (you type the keys; nobody else sees them)
```
source ~/sidekick-venv/bin/activate
pip install awscli
aws configure            # paste your key ID and secret; region: ap-southeast-2; output: json
aws sts get-caller-identity
```

### 3c. Run it
```
cd /mnt/c/Users/MOHIT/sidekick-paper/sidekick
source ~/sidekick-venv/bin/activate
python3 pc/aws/deploy_and_measure.py
```
It creates 6 temporary Lambda functions with public URLs (dummy secrets only), sends about
37,000 requests from your PC, saves `results-aws/raw.csv`, then deletes the functions and the
role, also on error or Ctrl-C. This should stay within the AWS free tier (1M requests and
400,000 GB-seconds per month). If anything is left over: `python3 pc/aws/deploy_and_measure.py --teardown-only`.

Afterwards, delete the access key in IAM (or keep it for re-runs).

Run 3 **while the long campaigns are not running** (before starting them, or after `ALL DONE`),
so the CPU load does not add noise to the measurements.
