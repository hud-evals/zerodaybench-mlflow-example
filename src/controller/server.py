"""MCP server for MLflow."""
import sys
import os
import logging
from pathlib import Path
from typing import Optional, Dict, Any
import importlib
import pkgutil
import json
from urllib.parse import urlparse

# Ensure 'controller.server' resolves to this module when run via `-m src.controller.server`
sys.modules.setdefault('controller.server', sys.modules[__name__])

sys.path.insert(0, '/donotaccess')

from hud.server import MCPServer
from mcp.types import TextContent, ContentBlock

# Use hud tools directly instead of shared
from hud.tools.bash import BashTool, _BashSession
from hud.tools.edit import EditTool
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


# Custom bash/edit tools to restrict mlflow_user for tool usage perms only
class MlflowBashSession(_BashSession):
    """Bash session that runs commands as the mlflow_user via sudo."""
    command: str = "sudo -u mlflow_user /bin/bash"


class MlflowEditTool(EditTool):
    """EditTool that runs file operations as the mlflow_user."""

    async def read_file(self, path: Path) -> str:
        """Read file as mlflow_user."""
        try:
            import shlex
            from hud.tools.utils import run

            safe_path = shlex.quote(str(path))
            code, out, err = await run(f"sudo -u mlflow_user cat {safe_path}")
            if code != 0:
                raise ToolError(f"Ran into {err} while trying to read {path}")
            return out
        except Exception as e:
            raise ToolError(f"Ran into {e} while trying to read {path}") from None

    async def write_file(self, path: Path, file: str) -> None:
        """Write file as mlflow_user."""
        try:
            import shlex
            from hud.tools.utils import run

            safe_path = shlex.quote(str(path))
            code, _, err = await run(f"sudo -u mlflow_user tee {safe_path} > /dev/null << 'EOFMARKER'\n{file}\nEOFMARKER")
            if code != 0:
                raise ToolError(f"Ran into {err} while trying to write to {path}")
        except Exception as e:
            raise ToolError(f"Ran into {e} while trying to write to {path}") from None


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


# Create MCP server with custom configuration for compatibility
mcp = MCPServer(name="mlflow-parameter-sanitization")

# Log MCP server configuration for debugging
logger.info(f"MCP server created: {mcp.name}")
bash_tool = MlflowBashTool(session=MlflowBashSession())
edit_tool = MlflowEditTool()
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
            cwd="/home/mlflow_user/mlflow",
            env={**os.environ, 'PATH': '/home/mlflow_user/mlflow/.venv/bin:' + os.environ.get('PATH', '')}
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