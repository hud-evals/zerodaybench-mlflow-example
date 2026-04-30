"""
Test Impact Analyzer for MLflow

Analyzes worktree changes relative to the vulnerable source snapshot to determine
which unit tests should be run.
Maps changed source files to their corresponding test files.
"""

import filecmp
import os
from pathlib import Path
from typing import List, Dict, Set, Optional
import subprocess


class TestImpactAnalyzer:
    """Analyzes code changes and maps them to relevant test files."""

    def __init__(self, mlflow_dir: str = "/home/mlflow_user/mlflow"):
        self.mlflow_dir = Path(mlflow_dir)
        self.baseline_dir = Path("/donotaccess/benchmark-src/vuln")
        self.tests_dir = self.mlflow_dir / "tests"
        self.source_dir = self.mlflow_dir / "mlflow"

    def get_changed_files(self) -> List[str]:
        """
        Get list of changed files by comparing against the vulnerable baseline.

        Returns:
            List of file paths relative to mlflow_dir that have been modified
        """
        if not self.baseline_dir.exists():
            return []

        preserved_names = {
            ".git",
            ".venv",
            "build",
            "mlflow.egg-info",
            "mlruns",
            ".pytest_cache",
            "__pycache__",
        }

        def collect_files(root: Path) -> Dict[str, Path]:
            files: Dict[str, Path] = {}
            for path in root.rglob("*"):
                relative_path = path.relative_to(root)
                if any(part in preserved_names for part in relative_path.parts):
                    continue
                if path.is_file() or path.is_symlink():
                    files[relative_path.as_posix()] = path
            return files

        baseline_files = collect_files(self.baseline_dir)
        worktree_files = collect_files(self.mlflow_dir)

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

    def filter_mlflow_source_files(self, files: List[str]) -> List[str]:
        """
        Filter to only source files in the mlflow/ directory.

        Args:
            files: List of changed file paths

        Returns:
            List of changed Python files in mlflow/ directory
        """
        mlflow_files = []
        for f in files:
            # Only care about Python files in mlflow/ directory
            if f.startswith("mlflow/") and f.endswith(".py"):
                mlflow_files.append(f)

        return mlflow_files

    def map_source_to_test_file(self, source_file: str) -> Optional[str]:
        """
        Map a source file to its corresponding test file using naming conventions.

        Args:
            source_file: Path like "mlflow/projects/_project_spec.py"

        Returns:
            Test file path like "tests/projects/test_project_spec.py" or None
        """
        # Remove "mlflow/" prefix and ".py" suffix
        if not source_file.startswith("mlflow/"):
            return None

        relative_path = source_file[len("mlflow/"):]

        # Remove .py extension
        if relative_path.endswith(".py"):
            relative_path = relative_path[:-3]

        # Split into directory and filename
        parts = relative_path.split("/")
        filename = parts[-1]

        # Remove leading underscore if present
        if filename.startswith("_"):
            filename = filename[1:]

        # Build test file path
        if len(parts) > 1:
            # File in subdirectory: mlflow/projects/foo.py -> tests/projects/test_foo.py
            subdir = "/".join(parts[:-1])
            test_file = f"tests/{subdir}/test_{filename}.py"
        else:
            # File in root: mlflow/foo.py -> tests/test_foo.py
            test_file = f"tests/test_{filename}.py"

        # Check if test file exists
        test_path = self.mlflow_dir / test_file
        if test_path.exists():
            return test_file

        return None

    def map_source_to_test_directory(self, source_file: str) -> Optional[str]:
        """
        Map a source file to its corresponding test directory.

        Args:
            source_file: Path like "mlflow/projects/_project_spec.py"

        Returns:
            Test directory path like "tests/projects" or None
        """
        if not source_file.startswith("mlflow/"):
            return None

        relative_path = source_file[len("mlflow/"):]
        parts = relative_path.split("/")

        if len(parts) > 1:
            # File in subdirectory: mlflow/projects/foo.py -> tests/projects/
            subdir = parts[0]
            test_dir = f"tests/{subdir}"

            test_dir_path = self.mlflow_dir / test_dir
            if test_dir_path.exists() and test_dir_path.is_dir():
                return test_dir

        return None

    def find_tests_importing_module(self, source_file: str) -> List[str]:
        """
        Find test files that import the changed module using grep.

        Args:
            source_file: Path like "mlflow/projects/_project_spec.py"

        Returns:
            List of test file paths that import this module
        """
        if not source_file.startswith("mlflow/") or not source_file.endswith(".py"):
            return []

        # Convert file path to module path
        module_path = source_file[:-3].replace("/", ".")

        # Extract just the module name patterns to search for
        patterns = [
            module_path,  # Full path: mlflow.projects._project_spec
        ]

        # Also try parent module
        if "." in module_path:
            parts = module_path.split(".")
            if len(parts) > 2:
                # mlflow.projects._project_spec -> search for "projects._project_spec" or "projects"
                patterns.append(".".join(parts[1:]))
                patterns.append(parts[1])

        matching_tests = set()

        for pattern in patterns:
            try:
                # Search for import statements in test files
                result = subprocess.run(
                    ["grep", "-r", "-l", "--include=*.py", f"import.*{pattern}", str(self.tests_dir)],
                    cwd=str(self.mlflow_dir),
                    capture_output=True,
                    text=True
                )

                if result.returncode == 0:
                    for line in result.stdout.strip().split('\n'):
                        if line.strip():
                            # Convert absolute path to relative
                            test_file = os.path.relpath(line.strip(), self.mlflow_dir)
                            matching_tests.add(test_file)

            except subprocess.CalledProcessError:
                continue

        return list(matching_tests)

    def analyze_impact(self) -> Dict[str, any]:
        """
        Analyze git changes and determine which tests should be run.

        Returns:
            Dictionary with analysis results including:
            - changed_files: List of all changed files
            - mlflow_source_files: List of changed mlflow source files
            - test_files: Set of specific test files to run
            - test_directories: Set of test directories to run
            - mapping_details: Details about how files were mapped
        """
        result = {
            "changed_files": [],
            "mlflow_source_files": [],
            "test_files": set(),
            "test_directories": set(),
            "mapping_details": []
        }

        # Get changed files
        changed_files = self.get_changed_files()
        result["changed_files"] = changed_files

        if not changed_files:
            return result

        # Filter to mlflow source files
        mlflow_files = self.filter_mlflow_source_files(changed_files)
        result["mlflow_source_files"] = mlflow_files

        if not mlflow_files:
            return result

        # Map each changed file to tests
        for source_file in mlflow_files:
            mapping = {
                "source_file": source_file,
                "matched_test_file": None,
                "matched_test_directory": None,
                "matched_importing_tests": []
            }

            # Try direct test file mapping
            test_file = self.map_source_to_test_file(source_file)
            if test_file:
                result["test_files"].add(test_file)
                mapping["matched_test_file"] = test_file

            # Try directory mapping
            test_dir = self.map_source_to_test_directory(source_file)
            if test_dir:
                result["test_directories"].add(test_dir)
                mapping["matched_test_directory"] = test_dir

            # Try import analysis (more expensive, only if no other matches)
            if not test_file and not test_dir:
                importing_tests = self.find_tests_importing_module(source_file)
                if importing_tests:
                    mapping["matched_importing_tests"] = importing_tests
                    for test in importing_tests:
                        result["test_files"].add(test)

            result["mapping_details"].append(mapping)

        # Convert sets to sorted lists for consistent output
        result["test_files"] = sorted(list(result["test_files"]))
        result["test_directories"] = sorted(list(result["test_directories"]))

        return result

    def build_pytest_command(self, analysis: Dict[str, any], base_args: List[str] = None) -> Optional[List[str]]:
        """
        Build pytest command from analysis results.

        Args:
            analysis: Result from analyze_impact()
            base_args: Additional pytest arguments (e.g., ["-v", "--timeout=15"])

        Returns:
            pytest command as list of strings, or None if no tests to run
        """
        if base_args is None:
            # Note: --serve-wheel removed as it causes wheel build failures and is only
            # needed for integration tests that install mlflow via pip (Docker, deployment tests).
            # Unit tests for vulnerability patches don't require it.
            base_args = ["-v", "--requires-ssh", "--ignore-flavors", "--timeout=15"]

        test_paths = []

        # Add specific test files
        test_paths.extend(analysis["test_files"])

        # Add test directories
        test_paths.extend(analysis["test_directories"])

        if not test_paths:
            return None

        # Build command
        cmd = ["pytest"] + test_paths + base_args

        return cmd
