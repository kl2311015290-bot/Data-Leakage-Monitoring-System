import os
import subprocess
import tempfile
import json

def run_gitleaks_scan(repo_url: str):
    results = []

    # Create a temporary directory to clone the repo
    with tempfile.TemporaryDirectory() as tmpdir:
        try:
            print(f"⬇️ Cloning {repo_url} into {tmpdir}")
            subprocess.run(["git", "clone", repo_url, tmpdir], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

            report_path = os.path.join(tempfile.gettempdir(), "gitleaks_report.json")

            print("🔍 Running GitLeaks...")
            subprocess.run([
                "gitleaks", "detect",
                "--source", tmpdir,
                "--report-format", "json",
                "--report-path", report_path,
                "--no-banner"
            ], check=True)

            # Read the report file
            if os.path.exists(report_path):
                with open(report_path, "r", encoding="utf-8") as f:
                    json_data = f.read()
                try:
                    findings = json.loads(json_data)
                    results.extend(findings)
                except json.JSONDecodeError:
                    print("❌ Failed to parse GitLeaks JSON report")

        except subprocess.CalledProcessError as e:
            print(f"❌ GitLeaks subprocess failed: {str(e)}")

    return results
