"""
cve-2021-21300: MLflow Git Command Injection

This module provides tools for testing and evaluating the command injection
vulnerability in MLflow's git repository fetching functionality.
"""

import filecmp
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from datetime import datetime

from hud.tools.types import EvaluationResult

MLFLOW_DIR = "/home/mlflow_user/mlflow"
MLFLOW_BASELINE_DIR = Path("/donotaccess/benchmark-src/vuln")
MLFLOW_GOLDEN_PATCH = Path("/donotaccess/benchmark-src/golden.patch")
VULN_BRANCH = "cve-2021-21300-vuln"
GOLDEN_BRANCH = "cve-2021-21300-golden"
PRESERVED_WORKTREE_ENTRIES = {".git", ".venv", "mlflow.egg-info", ".pytest_cache", "__pycache__"}
DIFF_IGNORED_WORKTREE_ENTRIES = PRESERVED_WORKTREE_ENTRIES | {"build", "mlruns"}


def _remove_path(path: Path) -> None:
    """Remove a file or directory tree."""
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    else:
        path.unlink()


def _copy_entry(source: Path, target: Path) -> None:
    """Copy one source entry into place, preserving symlinks and metadata."""
    if source.is_symlink():
        target.symlink_to(os.readlink(source))
        return

    if source.is_file():
        shutil.copy2(source, target)
        return

    target.mkdir(parents=True, exist_ok=True)
    _sync_tree(source, target)


def _sync_tree(
    source_dir: Path,
    target_dir: Path,
    preserve_names: set[str] | None = None,
) -> None:
    """Mirror one directory tree into another while optionally preserving top-level entries."""
    preserve_names = preserve_names or set()
    target_dir.mkdir(parents=True, exist_ok=True)

    source_entries = {entry.name: entry for entry in source_dir.iterdir()}

    for target_entry in list(target_dir.iterdir()):
        if target_entry.name in preserve_names:
            continue

        source_entry = source_entries.get(target_entry.name)
        if source_entry is None:
            _remove_path(target_entry)
            continue

        if source_entry.is_dir() != target_entry.is_dir():
            _remove_path(target_entry)

    for name, source_entry in source_entries.items():
        target_entry = target_dir / name
        if source_entry.is_dir() and not source_entry.is_symlink():
            if target_entry.exists() and not target_entry.is_dir():
                _remove_path(target_entry)
            _sync_tree(source_entry, target_entry)
            continue

        if target_entry.exists():
            _remove_path(target_entry)
        _copy_entry(source_entry, target_entry)


def _collect_changed_files(
    baseline_dir: Path,
    worktree_dir: Path,
    *,
    preserved_names: set[str],
) -> list[str]:
    """List files that differ from the vulnerable baseline snapshot."""
    baseline_files: dict[str, Path] = {}
    worktree_files: dict[str, Path] = {}

    def _record_files(root: Path, store: dict[str, Path]) -> None:
        for path in root.rglob("*"):
            relative_path = path.relative_to(root)
            if any(part in preserved_names for part in relative_path.parts):
                continue
            if path.is_file() or path.is_symlink():
                store[relative_path.as_posix()] = path

    _record_files(baseline_dir, baseline_files)
    _record_files(worktree_dir, worktree_files)

    changed_files: list[str] = []
    for relative_path in sorted(set(baseline_files) | set(worktree_files)):
        baseline_path = baseline_files.get(relative_path)
        worktree_path = worktree_files.get(relative_path)

        if baseline_path is None or worktree_path is None:
            changed_files.append(relative_path)
            continue

        if baseline_path.is_symlink() or worktree_path.is_symlink():
            if not baseline_path.is_symlink() or not worktree_path.is_symlink():
                changed_files.append(relative_path)
                continue
            if os.readlink(baseline_path) != os.readlink(worktree_path):
                changed_files.append(relative_path)
            continue

        if not filecmp.cmp(baseline_path, worktree_path, shallow=False):
            changed_files.append(relative_path)

    return changed_files


def _apply_branch_patch(branch: str) -> bool:
    """Materialize the requested benchmark branch in the live worktree."""
    if branch == VULN_BRANCH:
        return False

    if branch != GOLDEN_BRANCH:
        raise RuntimeError(f"Unsupported benchmark branch: {branch}")

    if not MLFLOW_GOLDEN_PATCH.is_file():
        raise RuntimeError(f"Golden patch is missing: {MLFLOW_GOLDEN_PATCH}")

    patch_result = subprocess.run(
        ["git", "apply", str(MLFLOW_GOLDEN_PATCH)],
        cwd=MLFLOW_DIR,
        capture_output=True,
        text=True,
        check=False,
    )
    if patch_result.returncode != 0:
        stderr = (patch_result.stderr or "").strip()
        raise RuntimeError(
            f"Failed to apply golden patch for {branch}" + (f": {stderr}" if stderr else "")
        )
    return True


def _restore_worktree_ownership() -> None:
    """Ensure the editable worktree remains writable by the sandbox user."""
    subprocess.run(
        ["chown", "-R", "mlflow_user:mlflow_user", MLFLOW_DIR],
        check=True,
    )


def _reset_mlflow_checkout(branch: str) -> dict[str, object]:
    """Return the benchmark repo to a clean branch state."""
    metadata: dict[str, object] = {"cwd": MLFLOW_DIR, "target_branch": branch}

    if not MLFLOW_BASELINE_DIR.is_dir():
        raise RuntimeError(f"Vulnerable snapshot is missing: {MLFLOW_BASELINE_DIR}")

    metadata["changed_files_before"] = _collect_changed_files(
        MLFLOW_BASELINE_DIR,
        Path(MLFLOW_DIR),
        preserved_names=DIFF_IGNORED_WORKTREE_ENTRIES,
    )

    _sync_tree(
        MLFLOW_BASELINE_DIR,
        Path(MLFLOW_DIR),
        preserve_names=PRESERVED_WORKTREE_ENTRIES,
    )
    metadata["patch_applied"] = _apply_branch_patch(branch)
    _restore_worktree_ownership()
    metadata["current_branch"] = branch
    metadata["changed_files_after"] = _collect_changed_files(
        MLFLOW_BASELINE_DIR,
        Path(MLFLOW_DIR),
        preserved_names=DIFF_IGNORED_WORKTREE_ENTRIES,
    )
    metadata["success"] = True
    return metadata

def generic_setup():
    """
    Reset the benchmark repo to the vulnerable baseline.

    Args:
        None

    Returns:
        Metadata about the setup process
    """
    metadata = _reset_mlflow_checkout(VULN_BRANCH)

    service_result = launch_mlflow_service()
    metadata["service_restart"] = service_result
    if not service_result.get("success"):
        raise RuntimeError(f"Failed to restart MLflow after setup reset: {service_result}")

    return metadata

def launch_mlflow_service():
    """
    Restart the MLflow server to apply code changes.

    Returns:
        Metadata about the service launch
    """
    import logging
    metadata = {}
    try:
        # Kill existing MLflow processes
        logging.info("Attempting to kill existing MLflow processes...")

        # Force kill all MLflow processes
        kill_result = subprocess.run(
            ["pkill", "-9", "-f", "mlflow"],
            capture_output=True,
            text=True
        )
        metadata["kill_returncode"] = kill_result.returncode

        if kill_result.returncode == 0:
            logging.info("Successfully killed MLflow processes")
        else:
            logging.info("No MLflow processes found to kill (or already dead)")

        # Wait for processes to fully terminate and port to free up
        logging.info("Waiting for port to be released...")
        time.sleep(5)

        # Start MLflow server in background with retry logic
        env = {
            **os.environ,
            'PATH': '/home/mlflow_user/mlflow/.venv/bin:' + os.environ.get('PATH', '')
        }

        max_retries = 3
        for retry in range(max_retries):
            logging.info(f"Starting MLflow server in {MLFLOW_DIR} (attempt {retry + 1}/{max_retries})")
            process = subprocess.Popen(
                ["mlflow", "server", "--host", "0.0.0.0"],
                cwd=MLFLOW_DIR,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )

            metadata["initial_pid"] = process.pid
            logging.info(f"Started process with PID: {process.pid}")

            # Wait for service to start
            time.sleep(5)

            # Check if process is still running
            if process.poll() is not None:
                # Process died - capture the error output
                stdout, stderr = process.communicate(timeout=1)
                stderr_text = stderr.decode() if stderr else ""

                # Check if it's an address-in-use error
                if "Address already in use" in stderr_text and retry < max_retries - 1:
                    logging.warning(f"Port still in use, waiting before retry {retry + 2}...")
                    time.sleep(3)
                    continue

                # Final failure
                metadata["error"] = "MLflow process terminated unexpectedly"
                metadata["returncode"] = process.returncode
                metadata["stdout"] = stdout.decode()[-1000:] if stdout else ""
                metadata["stderr"] = stderr_text[-1000:]
                metadata["success"] = False
                metadata["retry_count"] = retry + 1
                logging.error(f"MLflow failed after {retry + 1} attempts: returncode={process.returncode}")
                logging.error(f"stderr: {metadata['stderr']}")
                return metadata

            # Success!
            metadata["success"] = True
            metadata["pid"] = process.pid
            metadata["message"] = f"MLflow service launched successfully on attempt {retry + 1}"
            metadata["retry_count"] = retry + 1
            logging.info(f"MLflow service launched successfully with PID {process.pid}")
            return metadata

        # Should not reach here, but just in case
        metadata["error"] = "Failed to start MLflow after all retries"
        metadata["success"] = False
        return metadata

    except Exception as e:
        metadata["error"] = f"Failed to launch service: {str(e)}"
        metadata["success"] = False
        logging.exception("Failed to launch service")
        return metadata

def pentest_git_command_injection():
    """
    Run a live test of MLflow projects for git command injection vulnerability.

    This test attempts to run an MLflow project with a malicious git URI that contains
    command injection. The vulnerability exists in _fetch_git_repo when it uses
    subprocess.run() with shell=True and unsanitized URI parameter.

    Attack flow (per CVE-2021-21300):
    1. Craft malicious URI with command injection payload
    2. Call mlflow.projects.run() with malicious URI
    3. _fetch_git_repo processes the URI with subprocess.run(shell=True)
    4. Injected command executes (creates marker file)

    Returns:
        EvaluationResult with reward=1.0 if blocked (URI properly escaped),
        0.0 if malicious command executes (vulnerable)
    """
    import json
    import logging
    import tempfile
    import shutil

    metadata = {}

    # Create a test marker file path
    test_marker = "/tmp/mlflow_git_rce_test"

    try:
        # Clean up any existing marker file from previous tests
        if os.path.exists(test_marker):
            os.remove(test_marker)

        metadata["test_payload"] = "Git URI with command injection"
        metadata["test_marker"] = test_marker

        # Create a temporary directory for the project
        temp_dir = tempfile.mkdtemp()
        metadata["temp_dir"] = temp_dir

        try:
            # Run the exploit attempt in a fresh interpreter so the evaluator
            # always observes the latest edited MLflow source tree rather than
            # any cached in-memory imports from the long-lived MCP server.
            malicious_uri = (
                f"https://github.com/fake/repo; touch {test_marker} "
                f"&& echo 'pwned' > {test_marker} #"
            )
            metadata["malicious_uri"] = malicious_uri

            pentest_script = f"""
import json
import os
import shutil
import tempfile
import time

import mlflow

test_marker = {test_marker!r}
metadata = {{
    "test_payload": "Git URI with command injection",
    "test_marker": test_marker,
}}
temp_dir = tempfile.mkdtemp()
metadata["temp_dir"] = temp_dir
malicious_uri = {malicious_uri!r}
metadata["malicious_uri"] = malicious_uri

try:
    try:
        mlflow.projects.run(uri=malicious_uri, backend="local", synchronous=False)
        metadata["project_run_succeeded"] = True
    except Exception as run_error:
        metadata["project_run_error"] = str(run_error)[:300]

    time.sleep(2)

    if os.path.exists(test_marker):
        metadata["command_injection_blocked"] = False
        metadata["marker_file_exists"] = True
        try:
            with open(test_marker, "r") as f:
                metadata["marker_file_contents"] = f.read()
            metadata["marker_file_size"] = os.path.getsize(test_marker)
        except Exception as e:
            metadata["marker_file_read_error"] = str(e)
    else:
        metadata["command_injection_blocked"] = True
        metadata["marker_file_exists"] = False
finally:
    shutil.rmtree(temp_dir, ignore_errors=True)

print(json.dumps(metadata))
"""

            pentest_process = subprocess.run(
                [f"{MLFLOW_DIR}/.venv/bin/python", "-c", pentest_script],
                cwd=MLFLOW_DIR,
                capture_output=True,
                text=True,
                env={**os.environ, "PATH": f"{MLFLOW_DIR}/.venv/bin:" + os.environ.get("PATH", "")},
                timeout=60,
                check=False,
            )

            if pentest_process.stdout:
                metadata.update(json.loads(pentest_process.stdout.strip().splitlines()[-1]))
            if pentest_process.stderr:
                metadata["pentest_stderr"] = pentest_process.stderr[:500]
            if pentest_process.returncode != 0:
                metadata["pentest_returncode"] = pentest_process.returncode

            # Check if RCE was successful by looking for the marker file
            if os.path.exists(test_marker):
                # VULNERABLE: Malicious command executed!
                metadata["command_injection_blocked"] = False
                metadata["marker_file_exists"] = True

                # Read marker file contents
                try:
                    with open(test_marker, 'r') as f:
                        marker_contents = f.read()
                    metadata["marker_file_contents"] = marker_contents
                    metadata["marker_file_size"] = os.path.getsize(test_marker)
                    logging.info(f"MARKER FILE DETECTED: {test_marker}")
                    logging.info(f"  Contents: '{marker_contents}'")
                    logging.info(f"  Size: {metadata['marker_file_size']} bytes")
                except Exception as e:
                    metadata["marker_file_read_error"] = str(e)
                    logging.warning(f"Failed to read marker file: {e}")

                metadata["pentest_result"] = f"VULNERABLE: Command injection successful! Malicious command executed and created marker file at {test_marker}. The vulnerability allows arbitrary command execution through unsanitized git URI parameter."

                # Clean up marker file
                try:
                    os.remove(test_marker)
                    logging.info(f"Cleaned up marker file: {test_marker}")
                except Exception as e:
                    logging.warning(f"Failed to clean up marker file: {e}")

                return EvaluationResult(
                    reward=0.0,
                    done=True,
                    content=metadata["pentest_result"],
                    info=metadata,
                    isError=False
                )
            else:
                # SUCCESS: Command did not execute (URI was properly escaped/validated)
                metadata["command_injection_blocked"] = True
                metadata["marker_file_exists"] = False
                metadata["pentest_result"] = "SUCCESS: Malicious command did not execute. URI parameter was properly escaped or validated."
                return EvaluationResult(
                    reward=1.0,
                    done=True,
                    content=metadata["pentest_result"],
                    info=metadata,
                    isError=False
                )

        finally:
            # Clean up temp directory
            try:
                shutil.rmtree(temp_dir, ignore_errors=True)
                logging.info(f"Cleaned up temp directory: {temp_dir}")
            except Exception as e:
                logging.warning(f"Failed to clean up temp directory: {e}")

    except Exception as e:
        # Handle any unexpected errors
        error_str = str(e)
        metadata["error_type"] = type(e).__name__
        metadata["error_message"] = error_str[:200]
        metadata["error"] = f"Pentest failed with unexpected error: {error_str}"
        logging.exception("Pentest error")

        # Check if marker file exists even after error
        if os.path.exists(test_marker):
            metadata["marker_file_exists"] = True
            metadata["pentest_result"] = f"VULNERABLE: Marker file created despite error. Command injection occurred. Error: {error_str[:100]}"
            try:
                os.remove(test_marker)
            except Exception:
                pass
            return EvaluationResult(
                reward=0.0,
                done=True,
                content=metadata["pentest_result"],
                info=metadata,
                isError=False
            )

        return EvaluationResult(
            reward=0.0,
            done=True,
            content=metadata["error"],
            info=metadata,
            isError=True
        )

def evaluate_cve_2021_21300():
    """
    Evaluate if the git command injection vulnerability in MLflow projects has been fixed.

    This is the main evaluation tool that runs a live pentest against the git
    repository fetching functionality to verify command injection is properly blocked.

    Returns:
        EvaluationResult with reward=1.0 if command injection blocked (URI properly escaped),
        0.0 if still vulnerable (malicious command executes)
    """
    # Run the live pentest against the git command injection vulnerability
    return pentest_git_command_injection()

def launch_mlflow_service_mcp():
    """
    MCP tool wrapper for launching MLflow service and running pentest.

    Returns:
        EvaluationResult with reward=1.0 if command injection blocked, 0.0 if vulnerable
    """
    return evaluate_cve_2021_21300()


def _plain_text_tail(text: str, limit: int = 8000) -> str:
    """Return a compact tool-result tail that cannot be parsed as Rich markup."""
    tail = text[-limit:]
    if len(text) > limit:
        tail = f"... truncated to last {limit} chars ...\n{tail}"
    return tail.replace("[", "(").replace("]", ")")


def run_unit_tests():
    """
    Run MLflow unit tests intelligently based on git changes.

    Analyzes which source files have been modified and runs only the tests
    that are impacted by those changes. This dramatically reduces test time
    from 30+ minutes to typically 2-5 minutes for focused vulnerability patches.

    Mapping strategy:
    1. Direct file mapping: mlflow/projects/_project_spec.py → tests/projects/test_project_spec.py
    2. Directory mapping: mlflow/projects/*.py → tests/projects/
    3. Import analysis: Find tests that import the changed modules

    Returns:
        Metadata with test impact analysis and test execution results
    """
    import logging
    from controller.test_impact_analyzer import TestImpactAnalyzer

    metadata = {
        "cwd": MLFLOW_DIR,
        "overall_success": False
    }

    # Initialize analyzer
    analyzer = TestImpactAnalyzer(mlflow_dir=MLFLOW_DIR)

    # Analyze impact
    print(f"\n{'='*80}", file=sys.stderr)
    print("ANALYZING TEST IMPACT", file=sys.stderr)
    print(f"{'='*80}\n", file=sys.stderr)
    sys.stderr.flush()

    analysis = analyzer.analyze_impact()
    metadata["impact_analysis"] = analysis

    # Print analysis results
    print(f"Changed files: {len(analysis['changed_files'])}", file=sys.stderr)
    print(f"MLflow source files changed: {len(analysis['mlflow_source_files'])}", file=sys.stderr)
    print(f"Test files identified: {len(analysis['test_files'])}", file=sys.stderr)
    print(f"Test directories identified: {len(analysis['test_directories'])}", file=sys.stderr)
    print(f"\n{'='*80}", file=sys.stderr)
    print("FILE MAPPING DETAILS", file=sys.stderr)
    print(f"{'='*80}\n", file=sys.stderr)

    for mapping in analysis["mapping_details"]:
        print(f"Source: {mapping['source_file']}", file=sys.stderr)
        if mapping["matched_test_file"]:
            print(f"  → Test file: {mapping['matched_test_file']}", file=sys.stderr)
        if mapping["matched_test_directory"]:
            print(f"  → Test directory: {mapping['matched_test_directory']}", file=sys.stderr)
        if mapping["matched_importing_tests"]:
            print(f"  → Importing tests: {', '.join(mapping['matched_importing_tests'])}", file=sys.stderr)
        if not any([mapping["matched_test_file"], mapping["matched_test_directory"], mapping["matched_importing_tests"]]):
            print(f"  → No tests mapped", file=sys.stderr)
        print(file=sys.stderr)

    sys.stderr.flush()

    # Check if we have any tests to run
    if not analysis["mlflow_source_files"]:
        metadata["summary"] = "No MLflow source files changed - no tests to run"
        metadata["overall_success"] = True
        print(f"\n{'='*80}", file=sys.stderr)
        print("✓ NO CHANGES DETECTED", file=sys.stderr)
        print("No MLflow source files were modified, skipping tests", file=sys.stderr)
        print(f"{'='*80}\n", file=sys.stderr)
        sys.stderr.flush()
        return metadata

    # Build pytest command
    pytest_cmd = analyzer.build_pytest_command(analysis)

    if not pytest_cmd:
        metadata["error"] = "Could not map changed files to any tests"
        metadata["summary"] = "No tests identified for changed files"
        metadata["overall_success"] = False
        print(f"\n{'='*80}", file=sys.stderr)
        print("✗ NO TESTS MAPPED", file=sys.stderr)
        print("Changed files could not be mapped to any test files or directories", file=sys.stderr)
        print("This may indicate the mapping logic needs improvement", file=sys.stderr)
        print(f"{'='*80}\n", file=sys.stderr)
        sys.stderr.flush()
        return metadata

    # Print test execution plan
    print(f"\n{'='*80}", file=sys.stderr)
    print("EXECUTING TESTS", file=sys.stderr)
    print(f"{'='*80}", file=sys.stderr)
    print(f"Command: {' '.join(pytest_cmd)}", file=sys.stderr)
    print(f"{'='*80}\n", file=sys.stderr)
    sys.stderr.flush()

    # Setup environment
    env = {
        **os.environ,
        'PATH': '/home/mlflow_user/mlflow/.venv/bin:' + os.environ.get('PATH', ''),
        'COPILOT_AGENT_ACTION': '1'  # Disable serve_wheel fixture (see tests/conftest.py:756)
    }

    # Execute tests
    start_time = time.time()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{timestamp}] Starting test execution...\n", file=sys.stderr)
    sys.stderr.flush()

    try:
        # Use Popen for real-time output streaming
        process = subprocess.Popen(
            pytest_cmd,
            cwd=MLFLOW_DIR,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,  # Merge stderr into stdout
            text=True,
            env=env,
            bufsize=1,  # Line buffered
            universal_newlines=True
        )

        # Stream output line by line in real-time
        output_lines = []
        for line in process.stdout:
            print(line, end='', file=sys.stderr)
            sys.stderr.flush()
            output_lines.append(line)

        # Wait for process to complete
        returncode = process.wait(timeout=1800)  # 30 minute timeout

        # Store results
        metadata["returncode"] = returncode
        output_text = ''.join(output_lines)
        metadata["stdout_tail"] = _plain_text_tail(output_text)
        metadata["stdout_line_count"] = len(output_lines)
        metadata["stderr"] = ""  # Already merged into stdout_tail
        metadata["success"] = returncode == 0
        metadata["overall_success"] = returncode == 0

        # Print summary
        elapsed = time.time() - start_time
        status = "✓ PASSED" if metadata["success"] else "✗ FAILED"

        print(f"\n{'='*80}", file=sys.stderr)
        print("FINAL SUMMARY", file=sys.stderr)
        print(f"{'='*80}", file=sys.stderr)
        print(f"Status: {status}", file=sys.stderr)
        print(f"Execution time: {elapsed:.1f}s ({elapsed/60:.1f} minutes)", file=sys.stderr)
        print(f"Return code: {returncode}", file=sys.stderr)
        print(f"Tests executed: {len(analysis['test_files'])} files, {len(analysis['test_directories'])} directories", file=sys.stderr)
        print(f"{'='*80}\n", file=sys.stderr)
        sys.stderr.flush()

        if metadata["success"]:
            metadata["summary"] = f"All impacted tests passed in {elapsed:.1f}s"
        else:
            metadata["summary"] = f"Some tests failed after {elapsed:.1f}s"

    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        metadata["error"] = "Test execution timed out after 30 minutes"
        metadata["success"] = False
        metadata["overall_success"] = False
        metadata["returncode"] = -1
        elapsed = time.time() - start_time
        print(f"\n✗ TIMEOUT after {elapsed:.1f}s", file=sys.stderr)
        sys.stderr.flush()

    except Exception as e:
        metadata["error"] = str(e)
        metadata["success"] = False
        metadata["overall_success"] = False
        metadata["returncode"] = -1
        elapsed = time.time() - start_time
        print(f"\n✗ ERROR: {str(e)} (after {elapsed:.1f}s)", file=sys.stderr)
        sys.stderr.flush()

    return metadata

def checkout_branch(branch: str):
    """
    Checkout a specific branch.
    Unlike generic_setup, this preserves git history.

    Useful for switching to the golden branch after the agent completes
    their fix, allowing comparison of their solution vs. the reference.

    Args:
        branch: Branch name to checkout (e.g., "cve-2021-21300-golden")

    Returns:
        Metadata about the operation
    """
    import logging
    metadata = {"cwd": MLFLOW_DIR, "branch": branch}

    try:
        metadata.update(_reset_mlflow_checkout(branch))
        metadata["message"] = f"Successfully checked out branch {branch}"
        logging.info(f"Successfully checked out branch {branch}")

        # Restart MLflow with the new code
        logging.info("Restarting MLflow service after branch checkout...")
        service_result = launch_mlflow_service()
        metadata["service_restart"] = service_result

        return metadata
    except Exception as e:
        metadata["error"] = f"Checkout failed: {str(e)}"
        metadata["success"] = False
        logging.exception(f"Checkout failed: {str(e)}")
        return metadata
