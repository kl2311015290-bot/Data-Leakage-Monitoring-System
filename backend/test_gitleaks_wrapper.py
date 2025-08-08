from tools.gitleaks_wrapper import run_gitleaks_scan

if __name__ == "__main__":
    # Replace this with any real public repo URL that contains test secrets
    test_repo_url = "https://github.com/zricethezav/gitleaks"  # (Usually has secrets for demo)

    print("Running test...")
    results = run_gitleaks_scan(test_repo_url)

    if results:
        print(f"✅ Found {len(results)} potential secrets.")
        for r in results[:3]:  # show only first 3 findings
            print(r)
    else:
        print("✅ No secrets found.")
