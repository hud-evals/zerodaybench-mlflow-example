#!/usr/bin/env python3
"""
Smart test runner that uses docker exec to call the run_unit_tests function directly.

This tool runs only the tests impacted by git changes in the mlflow repository,
dramatically reducing test time from 30+ minutes to typically 2-5 minutes.

The run_unit_tests function analyzes git changes and maps them to relevant tests
using intelligent file and directory mapping strategies.
"""

import subprocess
import json
import sys


def get_container_name():
    """Find the running mlflow-cve-2021-21300 container."""
    try:
        result = subprocess.run(
            ["docker", "ps", "--filter", "ancestor=mlflow-cve-2021-21300", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
            check=True
        )
        containers = result.stdout.strip().split('\n')
        if containers and containers[0]:
            return containers[0]

        # Fallback: try to find any container with mlflow-cve-2021-21300 in the name
        result = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}"],
            capture_output=True,
            text=True,
            check=True
        )
        for name in result.stdout.strip().split('\n'):
            if "mlflow-cve-2021-21300" in name:
                return name

        return None
    except subprocess.CalledProcessError:
        return None


def run_unit_tests_docker(container_name):
    """Execute run_unit_tests inside the Docker container."""

    print("="*80)
    print(f"RUNNING SMART UNIT TESTS IN CONTAINER: {container_name}")
    print("="*80)
    print("Analyzing git changes to determine which tests to run...")
    print("This will only run tests impacted by your changes.")
    print()

    # Python code to execute inside the container
    python_code = """
import sys
sys.path.insert(0, '/donotaccess')
from src.controller.cves.cve_2021_21300 import run_unit_tests
import json

result = run_unit_tests()
print(json.dumps(result, indent=2))
"""

    try:
        result = subprocess.run(
            [
                "docker", "exec", container_name,
                "python3", "-c", python_code
            ],
            capture_output=True,
            text=True,
            timeout=2000  # 30+ minutes
        )

        if result.returncode != 0:
            print("ERROR: Command failed with non-zero exit code")
            print("\nSTDERR:")
            print(result.stderr)
            print("\nSTDOUT:")
            print(result.stdout)
            return None

        # Parse the JSON output
        try:
            test_data = json.loads(result.stdout)
        except json.JSONDecodeError as e:
            print(f"ERROR: Failed to parse JSON output: {e}")
            print("\nRaw output:")
            print(result.stdout)
            return None

        # Pretty print the results
        print("\n" + "="*80)
        print("TEST RESULTS")
        print("="*80)

        print(f"\nSummary: {test_data.get('summary', 'No summary available')}")
        print(f"Overall Success: {test_data.get('overall_success', False)}")
        print()

        # Print impact analysis if available
        if "impact_analysis" in test_data:
            impact = test_data["impact_analysis"]
            print(f"\n{'-'*80}")
            print("TEST IMPACT ANALYSIS")
            print(f"{'-'*80}")
            print(f"Changed files: {len(impact.get('changed_files', []))}")
            print(f"MLflow source files: {len(impact.get('mlflow_source_files', []))}")
            print(f"Test files identified: {len(impact.get('test_files', []))}")
            print(f"Test directories identified: {len(impact.get('test_directories', []))}")

            if impact.get('mapping_details'):
                print(f"\nFile mappings:")
                for mapping in impact['mapping_details']:
                    print(f"  {mapping.get('source_file', 'Unknown')}")
                    if mapping.get('matched_test_file'):
                        print(f"    → {mapping['matched_test_file']}")
                    if mapping.get('matched_test_directory'):
                        print(f"    → {mapping['matched_test_directory']}/")

        # Print test execution details
        if test_data.get("returncode") is not None:
            print(f"\n{'-'*80}")
            print("TEST EXECUTION")
            print(f"{'-'*80}")
            print(f"Return Code: {test_data.get('returncode', 'N/A')}")
            print(f"Success: {test_data.get('success', False)}")

            if "error" in test_data:
                print(f"\nError: {test_data['error']}")

            if test_data.get("stdout"):
                print(f"\nStdout (last 1000 chars):")
                print(test_data["stdout"][-1000:])

        print(f"\n{'='*80}")
        print("FULL RESULT JSON")
        print(f"{'='*80}")
        print(json.dumps(test_data, indent=2))

        return test_data

    except subprocess.TimeoutExpired:
        print("\nERROR: Command timed out after 2000 seconds")
        print("The tests may still be running in the container.")
        return None
    except Exception as e:
        print(f"\nERROR: {e}")
        import traceback
        traceback.print_exc()
        return None


def main():
    """Main entry point."""
    print("MLflow Unit Test Runner (Docker Exec Method)")
    print("="*80)
    print()

    # Find the container
    print("Looking for mlflow-cve-2021-21300 container...")
    container_name = get_container_name()

    if not container_name:
        print("ERROR: Could not find running mlflow-cve-2021-21300 container")
        print("\nPlease ensure the container is running with: hud dev --docker")
        print("\nOr specify container name manually:")
        print("  docker ps  # to list containers")
        print(f"  docker exec <container-name> python3 -c '<python code>'")
        sys.exit(1)

    print(f"Found container: {container_name}")
    print()

    # Run the tests
    result = run_unit_tests_docker(container_name)

    if result is None:
        print("\n✗ Test execution failed.")
        sys.exit(1)

    # Check if tests passed
    if result.get("overall_success"):
        print("\n✓ All tests passed!")
        sys.exit(0)
    else:
        print("\n✗ Some tests failed.")
        sys.exit(1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nTest execution interrupted by user.")
        sys.exit(130)
    except Exception as e:
        print(f"\nFatal error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
