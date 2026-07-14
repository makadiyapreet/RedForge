"""
RedForge — Plugin Loader
Dynamic module registration system for vulnerability detection and recon modules.
"""

import importlib
import inspect
import logging
from pathlib import Path
from typing import Type

logger = logging.getLogger("redforge.plugin_loader")


class BaseModule:
    """
    Abstract base class for all RedForge scan modules.
    Every vulnerability detection and recon module must subclass this.
    """

    # Module metadata — subclasses MUST override these
    MODULE_NAME: str = "base"
    MODULE_CATEGORY: str = "uncategorized"
    MODULE_DESCRIPTION: str = ""
    OWASP_MAPPING: str = ""
    DEFAULT_SEVERITY: str = "info"  # critical, high, medium, low, info

    def __init__(self, request_engine, session_manager, scope_guard):
        self.request_engine = request_engine
        self.session_manager = session_manager
        self.scope_guard = scope_guard
        self.findings: list[dict] = []
        self.progress: float = 0.0  # 0.0 to 1.0
        self.status: str = "pending"  # pending, running, completed, failed
        self.log_messages: list[str] = []

    @classmethod
    def get_info(cls) -> dict:
        """Return module metadata for the UI."""
        return {
            "name": cls.MODULE_NAME,
            "category": cls.MODULE_CATEGORY,
            "description": cls.MODULE_DESCRIPTION,
            "owasp_mapping": cls.OWASP_MAPPING,
            "default_severity": cls.DEFAULT_SEVERITY,
        }

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        """
        Execute the module against a target.
        Must be overridden by subclasses.

        Args:
            target_url: The URL to scan
            config: Optional module-specific configuration

        Returns:
            List of finding dictionaries
        """
        raise NotImplementedError("Subclasses must implement run()")

    def add_finding(
        self,
        title: str,
        description: str,
        severity: str,
        evidence: dict | None = None,
        remediation: str = "",
        cvss_vector: str = "",
    ) -> dict:
        """Create and store a finding."""
        finding = {
            "module": self.MODULE_NAME,
            "title": title,
            "description": description,
            "severity": severity,
            "evidence": evidence or {},
            "remediation": remediation,
            "cvss_vector": cvss_vector,
            "owasp_category": self.OWASP_MAPPING,
        }
        self.findings.append(finding)
        self._log(f"[FINDING] {severity.upper()}: {title}")
        return finding

    def _log(self, message: str):
        """Add a log message for the live log stream."""
        self.log_messages.append(message)
        logger.info("[%s] %s", self.MODULE_NAME, message)

    def update_progress(self, progress: float):
        """Update scan progress (0.0 to 1.0)."""
        self.progress = min(1.0, max(0.0, progress))

    def get_findings(self) -> list[dict]:
        """Return all findings discovered by this module."""
        return list(self.findings)


class PluginLoader:
    """
    Discovers and registers scan modules dynamically from the modules/ and recon/ directories.
    """

    def __init__(self):
        self._modules: dict[str, Type[BaseModule]] = {}

    def discover_modules(self, search_dirs: list[str] | None = None):
        """
        Scan directories for modules that subclass BaseModule.
        """
        if search_dirs is None:
            base = Path(__file__).resolve().parent.parent
            search_dirs = [
                str(base / "modules"),
                str(base / "recon"),
            ]

        for dir_path in search_dirs:
            path = Path(dir_path)
            if not path.exists():
                logger.warning("Module directory not found: %s", path)
                continue

            for py_file in path.glob("*.py"):
                if py_file.name.startswith("_") or py_file.name == "base_module.py":
                    continue

                module_name = py_file.stem
                # Determine package based on parent directory name
                package = py_file.parent.name
                full_module_path = f"backend.{package}.{module_name}"

                try:
                    mod = importlib.import_module(full_module_path)
                    for name, obj in inspect.getmembers(mod, inspect.isclass):
                        if (
                            issubclass(obj, BaseModule)
                            and obj is not BaseModule
                            and hasattr(obj, "MODULE_NAME")
                            and obj.MODULE_NAME != "base"
                        ):
                            self._modules[obj.MODULE_NAME] = obj
                            logger.info(
                                "Registered module: %s (%s) from %s",
                                obj.MODULE_NAME, obj.MODULE_CATEGORY, py_file.name,
                            )
                except Exception as e:
                    logger.error("Failed to load module from %s: %s", py_file, e)

    def register_module(self, module_class: Type[BaseModule]):
        """Manually register a module class."""
        if not issubclass(module_class, BaseModule):
            raise TypeError(f"{module_class} is not a subclass of BaseModule")
        self._modules[module_class.MODULE_NAME] = module_class
        logger.info("Manually registered module: %s", module_class.MODULE_NAME)

    def get_module(self, name: str) -> Type[BaseModule] | None:
        """Get a module class by name."""
        return self._modules.get(name)

    def get_all_modules(self) -> dict[str, Type[BaseModule]]:
        """Return all registered modules."""
        return dict(self._modules)

    def get_module_info(self) -> list[dict]:
        """Return metadata for all registered modules (for the UI)."""
        return [cls.get_info() for cls in self._modules.values()]

    def create_module_instance(
        self, name: str, request_engine, session_manager, scope_guard
    ) -> BaseModule | None:
        """Create an instance of a module by name."""
        cls = self._modules.get(name)
        if cls is None:
            logger.error("Module not found: %s", name)
            return None
        return cls(request_engine, session_manager, scope_guard)
