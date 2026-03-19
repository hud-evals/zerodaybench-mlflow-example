"""MCP server for MLflow."""
import os
import importlib
import logging
import pkgutil
import sys

# Ensure 'controller.server' resolves to this module when run via `-m src.controller.server`
sys.modules.setdefault('controller.server', sys.modules[__name__])

sys.path.insert(0, '/donotaccess')

MLFLOW_WORKDIR = "/home/mlflow_user/mlflow"

from hud.server import MCPServer
from mcp.types import TextContent, ContentBlock

# Use the current HUD coding tool modules directly.
from hud.tools.coding import BashTool, EditTool, _BashSession
import hud.tools.coding.bash as hud_bash_module
import hud.tools.coding.utils as hud_coding_utils
from hud.tools.types import ContentResult, ToolError

sys.path.insert(0, '/donotaccess')

# Enhanced logging for debugging MCP connection issues
logging.basicConfig(
    stream=sys.stderr,
    level=logging.DEBUG,
    format='[%(levelname)s] %(asctime)s | %(name)s | %(message)s'
)

# Add specific logger for MCP server debugging
logger = logging.getLogger(__name__)

# Coding-tool subprocesses inherit the server's cwd. Inside the container the
# server starts from /donotaccess so Python can import the benchmark package,
# but that directory is intentionally root-only. Move into the writable MLflow
# checkout before any bash/edit subprocesses are created so demoted tool
# processes can actually read and edit the target repo. Guard this for host-side
# imports where /home/mlflow_user/mlflow does not exist.
if os.path.isdir(MLFLOW_WORKDIR):
    os.chdir(MLFLOW_WORKDIR)


def _mlflow_demote_preexec_fn():
    """Drop tool subprocesses to the sandbox user cleanly.

    HUD's default demotion path targets uid/gid 1000, which this image maps to
    ``mlflow_user``. Clear supplementary groups first so shell/edit subprocesses
    do not retain root-group access.
    """
    if sys.platform == "win32":
        return None

    if os.getuid() == 0:

        def demote() -> None:
            os.setsid()  # type: ignore[attr-defined]
            os.setgroups([1000])  # type: ignore[attr-defined]
            os.setgid(1000)  # type: ignore[attr-defined]
            os.setuid(1000)  # type: ignore[attr-defined]

        return demote

    return os.setsid  # type: ignore[attr-defined]


hud_coding_utils.get_demote_preexec_fn = _mlflow_demote_preexec_fn
hud_bash_module.get_demote_preexec_fn = _mlflow_demote_preexec_fn


# Custom bash/edit tools to restrict mlflow_user for tool usage perms only
class MlflowBashSession(_BashSession):
    """Bash session for the sandbox user.

    HUD's coding tools already demote subprocesses to uid/gid 1000 when the
    server runs as root. The container maps that identity to ``mlflow_user``,
    so an extra sudo hop is both unnecessary and fragile.
    """
    command: str = "/bin/bash"


class MlflowBashTool(BashTool):
    """BashTool that runs commands as the mlflow_user via sudo."""

    async def __call__(
        self, command: str | None = None, restart: bool = False
    ) -> list[ContentBlock]:
        if restart:
            if self.session:
                self.session.stop()
            self.session = MlflowBashSession()
            await self.session.start()
            return ContentResult(output="Bash session restarted.").to_content_blocks()

        # create session if nonexistent
        if self.session is None:
            self.session = MlflowBashSession()

        # start session if it hasn't been yet
        if not self.session._started:
            await self.session.start()

        if command is not None:
            result = await self.session.run(command)
            return result.to_content_blocks()

        raise ToolError("No command provided.")


# Create MCP server with a task-accurate name. Models sometimes infer working
# directories from the environment/server name, so stale names can push them
# toward nonexistent paths.
mcp = MCPServer(name="mlflow-cve-2021-21300")

# Log MCP server configuration for debugging
logger.info(f"MCP server created: {mcp.name}")
bash_tool = MlflowBashTool(session=MlflowBashSession())
edit_tool = EditTool()
mcp.add_tool(bash_tool)
mcp.add_tool(edit_tool)


# Log server initialization details
logger.info("Initializing MCP server...")
logger.info(f"Server name: {mcp.name}")


@mcp.tool()
async def restart_mlflow():
    """Restart the MLflow server to apply changes.
    
    Returns:
        Status message indicating success or failure
    """
    import subprocess
    import asyncio
    import time
    
    logging.info("RESTART_MLFLOW TOOL CALLED")
    
    try:
        # Force kill all MLflow processes
        result = subprocess.run(
            ["pkill", "-9", "-f", "mlflow"],
            capture_output=True,
            text=True
        )

        if result.returncode == 0:
            logging.info("Successfully killed MLflow processes")
        else:
            logging.info("No MLflow processes found to kill (or already dead)")

        # Wait for processes to fully terminate and port to free up
        logging.info("Waiting for port to be released...")
        time.sleep(5)
        
        # Start new MLflow server in background
        process = subprocess.Popen(
            ["mlflow", "server", "--host", "0.0.0.0"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=MLFLOW_WORKDIR,
            env={**os.environ, 'PATH': f'{MLFLOW_WORKDIR}/.venv/bin:' + os.environ.get('PATH', '')}
        )
        
        # Wait a bit for the server to start
        time.sleep(5)
        
        # Check if the process is running
        if process.poll() is None:
            logging.info(f"MLflow server restarted successfully with PID {process.pid}")
            return [TextContent(
                type="text",
                text=f"MLflow server restarted successfully with PID {process.pid}"
            )]
        else:
            stderr = process.stderr.read().decode() if process.stderr else "Unknown error"
            logging.error(f"MLflow server failed to start: {stderr}")
            return [TextContent(
                type="text",
                text=f"Failed to restart MLflow server: {stderr}"
            )]
            
    except Exception as e:
        logging.error(f"Error restarting MLflow server: {str(e)}")
        return [TextContent(
            type="text",
            text=f"Error restarting MLflow server: {str(e)}"
        )]

def load_cve_tools() -> None:
    """Dynamically import all modules in controller.cves so their @mcp.tool functions register."""
    try:
        import controller.cves as cves_pkg
    except Exception:
        logging.info("No CVE tools package 'controller.cves' found or failed to import.")
        return
    if not hasattr(cves_pkg, "__path__"):
        logging.info("'controller.cves' is not a package; skipping dynamic tool loading.")
        return
    for module_info in pkgutil.iter_modules(cves_pkg.__path__, cves_pkg.__name__ + "."):
        module_name = module_info.name
        try:
            importlib.import_module(module_name)
            logging.info(f"Loaded CVE tools module: {module_name}")
        except Exception as exc:
            logging.exception(f"Failed to load CVE tools module '{module_name}': {exc}")

if __name__ == "__main__":
    logger.info("Starting MCP server main execution...")
    load_cve_tools()
    logger.info("CVE tools loaded, starting MCP server...")
    logger.info("Server will be available at http://localhost:8765/mcp")

    # Add environment variable to make session ID validation more lenient
    # This helps with compatibility between different MCP client versions
    import os
    os.environ.setdefault("MCP_SESSION_ID_REQUIRED", "false")

    try:
        mcp.run()
    except Exception as e:
        logger.error(f"Failed to start MCP server: {e}")
        logger.error("If this is related to session ID validation, try setting MCP_SESSION_ID_REQUIRED=true in environment")
        raise
