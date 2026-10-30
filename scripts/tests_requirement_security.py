"""M0 security: runtime requirement pins and CI audit gate.

Verifies the exact M0 slice against the independently observed minimum
pypdf 6.19.0 (covers PYSEC-2026-4154/4160/4159/4156/4155/4157 seen in the
parent dependency baseline advisories.json: fix floors 6.18.1 and 6.19.0,
so the floor covering all six is 6.19.0).

Step extraction is structural, not lexical: the workflow is parsed with a
duplicate-rejecting SafeLoader subclass (PyYAML, quality-only dependency)
into plain mappings, so if:/continue-on-error: are checked identically in
first/middle/last position. Unsafe tags, duplicate keys, and shapes
outside the bounded supported contract fail closed instead of executing
anything or pretending to be a full GitHub Actions engine.

Run: python -m unittest scripts.tests_requirement_security -v
"""

import re
import shlex
import shutil
import tempfile
import unittest
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
MINIMUM_PYPDF = (6, 19, 0)


def _read_lines(path: Path) -> tuple[str, list[str]]:
    """Read a text file and return raw text plus stripped lines."""
    text = path.read_text(encoding="utf-8")
    return text, [line.strip() for line in text.splitlines()]


def _find_pin(lines: list[str], name: str) -> list[str]:
    """Find exact == pins for a distribution name in stripped lines."""
    pins = [
        line
        for line in lines
        if re.match(r"(?i)^" + re.escape(name) + r"\s*==", line)
    ]
    return pins


class _UniqueKeySafeLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate mapping keys.

    Stock SafeLoader silently keeps the last duplicate key, which would let
    one ambiguous step mean two things at once. Failing closed here keeps
    the guard a bounded static check instead of a YAML guessing engine.
    """


def _construct_mapping_reject_duplicates(
    loader: _UniqueKeySafeLoader, node: Any, deep: bool = False
) -> dict[Any, Any]:
    """Build a mapping, raising ConstructorError on duplicate keys.

    Unhashable (complex) keys are also rejected: they cannot be compared
    for the duplicate check, so they are outside the supported contract.
    """
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=True)
        try:
            duplicate = key in mapping
        except TypeError as exc:
            raise yaml.constructor.ConstructorError(
                None,
                None,
                f"unhashable mapping key outside supported contract: {key!r}",
                key_node.start_mark,
            ) from exc
        if duplicate:
            raise yaml.constructor.ConstructorError(
                None,
                None,
                f"duplicate mapping key outside supported contract: {key!r}",
                key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=True)
    return mapping


_UniqueKeySafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping_reject_duplicates,
)


def _parse_workflow_document(text: str) -> tuple[Any, str]:
    """Safely parse workflow text into plain Python objects.

    Uses only the SafeLoader family via a loader instance (never the
    general-purpose Loader or any constructor that builds arbitrary Python
    objects); nothing is executed. Returns (document, "") on success,
    else (None, reason). Custom/unsafe tags, multi-document streams,
    duplicate keys, and scalar/sequence roots all fail closed here.
    """
    try:
        loader = _UniqueKeySafeLoader(text)
        try:
            document = loader.get_single_data()
        finally:
            loader.dispose()
    except yaml.YAMLError as exc:
        return None, f"workflow is not safely parseable YAML: {type(exc).__name__}"
    if not isinstance(document, dict):
        return None, "workflow root must be a mapping"
    return document, ""


def _workflow_shell_override_reason(
    document: dict[str, Any], job: dict[str, Any]
) -> str:
    """Return a reason when workflow/job defaults.run.shell overrides execution.

    A custom shell substitutes {0} with the path of a generated script
    file, so `shell: echo {0}` echoes that path instead of executing the
    run: body. Any explicit defaults.run.shell at the workflow scope or
    the required jobs.tests scope would apply to the required
    audit/guard steps, so this bounded check fails closed on any present
    non-empty shell there. Other jobs' own shells are out of scope and
    never inspected here. The canonical workflow defines no defaults, so
    it is unaffected. This is not a full GitHub Actions shell engine.
    """
    defaults = document.get("defaults")
    if isinstance(defaults, dict):
        run = defaults.get("run")
        if isinstance(run, dict) and "shell" in run and run["shell"] not in (None, ""):
            return (
                "workflow defaults.run.shell overrides execution context, "
                f"failing closed: {run['shell']!r}"
            )
    job_defaults = job.get("defaults")
    if isinstance(job_defaults, dict):
        job_run = job_defaults.get("run")
        if (
            isinstance(job_run, dict)
            and "shell" in job_run
            and job_run["shell"] not in (None, "")
        ):
            return (
                "required tests job defaults.run.shell overrides execution context, "
                f"failing closed: {job_run['shell']!r}"
            )
    return ""


def _workflow_steps(text: str) -> list[dict[str, Any]]:
    """Return step mappings owned by the unconditional required tests job.

    Other jobs cannot supply this job's audit, install or self-guard.
    Conditional/nonblocking owners and missing or malformed steps fail
    closed; this is a bounded check of jobs.tests, not a GHA interpreter.
    """
    document, error = _parse_workflow_document(text)
    if error:
        raise AssertionError(error)
    jobs = document.get("jobs")
    if not isinstance(jobs, dict):
        raise AssertionError("workflow must define a jobs mapping")
    job = jobs.get("tests")
    if not isinstance(job, dict):
        raise AssertionError("workflow must define the required tests job")
    if "if" in job:
        raise AssertionError("required tests job must be unconditional")
    if "continue-on-error" in job and job["continue-on-error"] is not False:
        raise AssertionError("required tests job must not mask failures")
    shell_reason = _workflow_shell_override_reason(document, job)
    if shell_reason:
        raise AssertionError(shell_reason)
    steps = job.get("steps")
    if not isinstance(steps, list) or not steps:
        raise AssertionError("required tests job must have a nonempty steps sequence")
    if any(not isinstance(step, dict) for step in steps):
        raise AssertionError("required tests job has a non-mapping step")
    return steps



def _command_code(run_value: str) -> str:
    """Return the executable shell code of a run: value.

    A '#' starting a shell comment (start of value or after whitespace) is
    not a command, so that tail is stripped before matching. Quoted '#'
    edge cases are outside the bounded contract.
    """
    code = run_value.strip()
    if code.startswith("#"):
        return ""
    return re.split(r"[ \t]+#", code, maxsplit=1)[0].strip()


def _command_arguments(code: str) -> tuple[str, ...]:
    """Parse one bounded POSIX command as arguments, never execute it.

    Shell control operators and malformed quoting are unsupported rather
    than interpreted. Callers accept only the concrete CI argv forms;
    a module name inside a Python -c string is not a module invocation.
    """
    try:
        lexer = shlex.shlex(code, posix=True, punctuation_chars=";&|()<>")
        lexer.whitespace_split = True
        lexer.commenters = "#"
        arguments = tuple(lexer)
    except ValueError:
        return ()
    if any(token and all(char in ";&|()<>" for char in token) for token in arguments):
        return ()
    return arguments


def _is_audit_command(code: str) -> bool:
    """Accept the supported blocking audit argv, not text containing it."""
    arguments = _command_arguments(code)
    return arguments in (
        ("python", "-m", "pip_audit", "-r", "requirements.txt", "--disable-pip", "--no-deps"),
        ("pip-audit", "-r", "requirements.txt", "--disable-pip", "--no-deps"),
    )


def _is_guard_command(code: str) -> bool:
    """Accept the actual unconditional unittest argv used by this workflow."""
    return _command_arguments(code) == (
        "python", "-m", "unittest", "scripts.tests_requirement_security"
    )


def _is_install_command(code: str, requirements: str = "requirements.txt") -> bool:
    """Accept the real runtime-install argv, never an echoed or printed copy."""
    return _command_arguments(code) == (
        "python", "-m", "pip", "install", "-r", requirements
    )


def _parsed_steps_with_commands(
    text: str, matches: Callable[[str], bool], mentions: Callable[[str], bool]
) -> list[tuple[str, dict[str, Any]]]:
    """Pair each parsed step whose run: really executes the target.

    `matches` decides execution on comment-stripped code; `mentions`
    decides suspicion on the raw run string. A multi-line (block-scalar)
    run: that mentions the target is included with an unsupported marker
    so the blocking check fails closed instead of emulating a shell.
    Steps whose run: merely names the target (name: fields, YAML or shell
    comments, echo text) never match by construction.
    """
    found: list[tuple[str, dict[str, Any]]] = []
    for step in _workflow_steps(text):
        run_value = step.get("run")
        if not isinstance(run_value, str):
            continue
        if "\n" in run_value:
            if mentions(run_value):
                marked = dict(step)
                marked["unsupported-ambiguous-format"] = "block-scalar-run"
                found.append((_command_code(run_value), marked))
            continue
        code = _command_code(run_value)
        if matches(code):
            found.append((code, step))
    return found


def _audit_steps_with_attributes(text: str) -> list[tuple[str, dict[str, Any]]]:
    """Pair each parsed step whose run: really executes pip-audit."""

    def _matches(code: str) -> bool:
        return _is_audit_command(code)

    def _mentions(raw: str) -> bool:
        return "pip_audit" in raw or "pip-audit" in raw

    return _parsed_steps_with_commands(text, _matches, _mentions)


def _audit_step_blocking_reason(command: str, step: Mapping[str, Any]) -> str:
    """Return "" when a parsed audit/guard step is unconditional and blocking.

    ANY `if:` key (including `if: false`, in first/middle/last position
    alike since mappings have no order) disables or conditions the step,
    so it is rejected. `continue-on-error:` must be absent or boolean
    false; any other value fails closed. `||` in the command would mask
    failure and is rejected. An explicit step `shell:` would substitute
    {0} with a generated script path (so `echo {0}` echoes the path
    instead of executing the body) and is rejected as an unsupported
    execution context. This is a bounded static check, not a shell engine.
    """
    marker = step.get("unsupported-ambiguous-format")
    if isinstance(marker, str) and marker:
        return f"step has unsupported ambiguous format, failing closed: {marker!r}"
    if "||" in command:
        return f"audit command must not mask failure with ||: {command!r}"
    if "if" in step:
        return f"audit step must not carry an if: condition: {step.get('if')!r}"
    continue_on_error = step.get("continue-on-error")
    if continue_on_error is not None and continue_on_error is not False:
        return (
            "audit step must not set continue-on-error "
            f"(must be absent or false): {continue_on_error!r}"
        )
    shell = step.get("shell")
    if "shell" in step and shell not in (None, ""):
        return (
            "audit/guard step must not override shell execution context, "
            f"failing closed: {shell!r}"
        )
    return ""


def _guard_steps_with_attributes(text: str) -> list[tuple[str, dict[str, Any]]]:
    """Pair each parsed step whose run: really executes this guard file."""

    def _matches(code: str) -> bool:
        return _is_guard_command(code)

    def _mentions(raw: str) -> bool:
        return (
            "scripts.tests_requirement_security" in raw
            and "python -m unittest" in raw
        )

    return _parsed_steps_with_commands(text, _matches, _mentions)


def _install_step_index(text: str, *, quality: bool = False) -> int:
    """Return the unconditional install's position inside jobs.tests only."""
    requirements = "deploy/quality-requirements.txt" if quality else "requirements.txt"
    for idx, step in enumerate(_workflow_steps(text)):
        run_value = step.get("run")
        if not isinstance(run_value, str):
            continue
        code = _command_code(run_value)
        if _is_install_command(code, requirements):
            if _audit_step_blocking_reason(code, step):
                return -1
            return idx
    return -1


class RequirementPinTests(unittest.TestCase):
    def test_pypdf_requirement_pin_meets_minimum_6_19_0(self):
        """requirements.txt must pin pypdf at/above the observed 6.19.0 floor."""
        path = ROOT / "requirements.txt"
        self.assertTrue(path.is_file(), "requirements.txt missing")
        _, lines = _read_lines(path)
        pins = _find_pin(lines, "pypdf")
        self.assertEqual(len(pins), 1, f"expected one exact pypdf pin, got {pins}")
        match = re.match(r"(?i)^pypdf\s*==\s*([0-9][0-9A-Za-z.\-]*)\s*$", pins[0])
        self.assertIsNotNone(match, f"pypdf pin must be exact ==, got {pins[0]!r}")
        version = match.group(1)
        parts = tuple(int(p) for p in version.split(".")[:3])
        self.assertGreaterEqual(
            parts,
            MINIMUM_PYPDF,
            f"pypdf {version} below independently observed minimum 6.19.0",
        )

    def test_quality_requirements_pin_pip_audit_and_retain_ruff(self):
        """quality requirements must pin pip-audit, PyYAML parser, keep Ruff."""
        path = ROOT / "deploy" / "quality-requirements.txt"
        self.assertTrue(path.is_file(), "deploy/quality-requirements.txt missing")
        _, lines = _read_lines(path)
        audit_pins = _find_pin(lines, "pip-audit")
        self.assertEqual(
            len(audit_pins), 1, f"expected one exact pip-audit pin, got {audit_pins}"
        )
        self.assertEqual(
            audit_pins[0].strip().lower(),
            "pip-audit==2.10.1",
            f"pip-audit must be exactly ==2.10.1, got {audit_pins[0]!r}",
        )
        ruff_pins = _find_pin(lines, "ruff")
        self.assertEqual(
            len(ruff_pins), 1, f"expected retained ruff pin, got {ruff_pins}"
        )
        self.assertEqual(
            ruff_pins[0].strip().lower(),
            "ruff==0.16.6",
            f"ruff must stay ==0.16.6, got {ruff_pins[0]!r}",
        )
        yaml_pins = _find_pin(lines, "pyyaml")
        self.assertEqual(
            len(yaml_pins), 1, f"expected one exact PyYAML pin, got {yaml_pins}"
        )
        self.assertEqual(
            yaml_pins[0].strip().lower(),
            "pyyaml==6.0.3",
            f"PyYAML must be exactly ==6.0.3, got {yaml_pins[0]!r}",
        )

    def test_quality_workflow_audits_requirements_and_covers_operations_people(self):
        """CI must audit requirements (no-deps/disable-pip) and lint/compile ops+people."""
        path = ROOT / ".github" / "workflows" / "quality.yml"
        self.assertTrue(path.is_file(), ".github/workflows/quality.yml missing")
        text = path.read_text(encoding="utf-8")
        steps = _audit_steps_with_attributes(text)
        self.assertTrue(
            steps,
            "parsed pip-audit run step missing from quality.yml",
        )
        for command, step in steps:
            reason = _audit_step_blocking_reason(command, step)
            self.assertEqual(reason, "", reason)
            self.assertIn(
                "requirements.txt",
                command,
                f"active audit command must reference requirements.txt: {command!r}",
            )
            self.assertIn(
                "--disable-pip",
                command,
                f"active audit command must carry --disable-pip: {command!r}",
            )
            self.assertIn(
                "--no-deps",
                command,
                f"active audit command must carry --no-deps: {command!r}",
            )
        run_commands = [
            _command_code(step["run"])
            for step in _workflow_steps(text)
            if isinstance(step.get("run"), str)
        ]
        ruff_commands = [code for code in run_commands if "ruff check" in code]
        self.assertTrue(ruff_commands, "fatal ruff check command missing from quality.yml")
        self.assertTrue(
            any("operations" in code and "people" in code for code in ruff_commands),
            f"ruff fatal-lint command must include operations and people: {ruff_commands}",
        )
        compile_commands = [code for code in run_commands if "compileall" in code]
        self.assertTrue(compile_commands, "compileall command missing from quality.yml")
        self.assertTrue(
            any(
                "operations" in code and "people" in code
                for code in compile_commands
            ),
            f"compile command must include operations and people: {compile_commands}",
        )

    def test_workflow_rejects_commented_audit(self) -> None:
        """Copied workflow with commented audit must be rejected by real guard."""
        workflow = (ROOT / ".github" / "workflows" / "quality.yml").read_text(
            encoding="utf-8"
        )
        audit_line = next(
            line
            for line in workflow.splitlines()
            if "pip_audit" in line and "run:" in line
        )
        mutated = workflow.replace(
            audit_line, audit_line.replace("- run:", "# - run:", 1)
        )
        with tempfile.TemporaryDirectory() as tmp:
            fixture = Path(tmp)
            (fixture / "deploy").mkdir(parents=True, exist_ok=True)
            (fixture / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
            shutil.copyfile(
                ROOT / "requirements.txt", fixture / "requirements.txt"
            )
            shutil.copyfile(
                ROOT / "deploy" / "quality-requirements.txt",
                fixture / "deploy" / "quality-requirements.txt",
            )
            (fixture / ".github" / "workflows" / "quality.yml").write_text(
                mutated, encoding="utf-8"
            )
            previous = globals()["ROOT"]
            globals()["ROOT"] = fixture
            try:
                with self.assertRaises(
                    AssertionError, msg="commented audit must be rejected"
                ):
                    RequirementPinTests().test_quality_workflow_audits_requirements_and_covers_operations_people()
            finally:
                globals()["ROOT"] = previous

    def _mutated_fixture_root(
        self, mutated_workflow: str
    ) -> tuple[Path, object, tempfile.TemporaryDirectory[str]]:
        """Copy valid pins plus a mutated workflow into a temp fixture root."""
        tmp = tempfile.TemporaryDirectory()
        fixture = Path(tmp.name)
        (fixture / "deploy").mkdir(parents=True, exist_ok=True)
        (fixture / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / "requirements.txt", fixture / "requirements.txt")
        shutil.copyfile(
            ROOT / "deploy" / "quality-requirements.txt",
            fixture / "deploy" / "quality-requirements.txt",
        )
        (fixture / ".github" / "workflows" / "quality.yml").write_text(
            mutated_workflow, encoding="utf-8"
        )
        previous = globals()["ROOT"]
        globals()["ROOT"] = fixture
        return fixture, previous, tmp

    def test_workflow_rejects_disabled_audit(self) -> None:
        """Copied workflow with if:false audit must be rejected by real guard."""
        workflow = (ROOT / ".github" / "workflows" / "quality.yml").read_text(
            encoding="utf-8"
        )
        audit_line = next(
            line
            for line in workflow.splitlines()
            if "pip_audit" in line and "run:" in line
        )
        mutated = workflow.replace(
            audit_line, audit_line + "\n        if: false", 1
        )
        _, previous, tmp = self._mutated_fixture_root(mutated)
        try:
            with self.assertRaises(
                AssertionError, msg="disabled audit must be rejected"
            ):
                RequirementPinTests().test_quality_workflow_audits_requirements_and_covers_operations_people()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()

    def test_workflow_rejects_nonblocking_audit(self) -> None:
        """Copied workflow with continue-on-error audit must be rejected."""
        workflow = (ROOT / ".github" / "workflows" / "quality.yml").read_text(
            encoding="utf-8"
        )
        audit_line = next(
            line
            for line in workflow.splitlines()
            if "pip_audit" in line and "run:" in line
        )
        mutated = workflow.replace(
            audit_line, audit_line + "\n        continue-on-error: true", 1
        )
        _, previous, tmp = self._mutated_fixture_root(mutated)
        try:
            with self.assertRaises(
                AssertionError, msg="nonblocking audit must be rejected"
            ):
                RequirementPinTests().test_quality_workflow_audits_requirements_and_covers_operations_people()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()

    def test_workflow_rejects_masked_audit_command(self) -> None:
        """Copied workflow with || true masked audit must be rejected."""
        workflow = (ROOT / ".github" / "workflows" / "quality.yml").read_text(
            encoding="utf-8"
        )
        audit_line = next(
            line
            for line in workflow.splitlines()
            if "pip_audit" in line and "run:" in line
        )
        mutated = workflow.replace(audit_line, audit_line + " || true", 1)
        _, previous, tmp = self._mutated_fixture_root(mutated)
        try:
            with self.assertRaises(
                AssertionError, msg="masked audit must be rejected"
            ):
                RequirementPinTests().test_quality_workflow_audits_requirements_and_covers_operations_people()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()

    def test_quality_workflow_executes_requirement_security_guard(self) -> None:
        """CI must run the requirement guard via explicit unittest after install."""
        path = ROOT / ".github" / "workflows" / "quality.yml"
        self.assertTrue(path.is_file(), ".github/workflows/quality.yml missing")
        text = path.read_text(encoding="utf-8")
        steps = _guard_steps_with_attributes(text)
        self.assertTrue(
            steps,
            "explicit guard step python -m unittest "
            "scripts.tests_requirement_security missing from quality.yml",
        )
        install_idx = _install_step_index(text)
        self.assertNotEqual(
            install_idx, -1, "install step pip install -r requirements.txt missing"
        )
        guard_idx = next((
            idx for idx, step in enumerate(_workflow_steps(text))
            if isinstance(step.get("run"), str)
            and _is_guard_command(_command_code(step["run"]))
        ), -1)
        self.assertGreater(
            guard_idx,
            install_idx,
            "guard step must run after pip install -r requirements.txt",
        )
        quality_idx = _install_step_index(text, quality=True)
        self.assertNotEqual(quality_idx, -1, "quality dependencies must install in jobs.tests")
        self.assertGreater(guard_idx, quality_idx, "guard must follow the quality dependency install")
        for command, step in steps:
            reason = _audit_step_blocking_reason(command, step)
            self.assertEqual(reason, "", reason)

    def _mutated_fixture_with_before_run_attribute(
        self, target: str, attribute: str
    ) -> tuple[object, tempfile.TemporaryDirectory[str]]:
        """Copy valid pins plus workflow with attribute BEFORE run into temp.

        Meaningful copied-workflow regression from the parent order probe:
        a valid YAML step may list if:/continue-on-error: BEFORE the run:
        key, so the guard must reject regardless of key order. Mutates only
        the copied workflow, keeping real guard code and valid pins.
        """
        workflow = (ROOT / ".github" / "workflows" / "quality.yml").read_text(
            encoding="utf-8"
        )
        line = next(
            value for value in workflow.splitlines() if "- run:" in value and target in value
        )
        spaces = " " * (len(line) - len(line.lstrip(" ")))
        command = line.strip().removeprefix("- ")
        replacement = (
            spaces
            + "- name: Synthetic parent ordering fixture\n"
            + spaces
            + "  "
            + attribute
            + "\n"
            + spaces
            + "  "
            + command
        )
        mutated = workflow.replace(line, replacement, 1)
        self.assertNotEqual(workflow, mutated)
        _, previous, tmp = self._mutated_fixture_root(mutated)
        return previous, tmp

    def test_workflow_rejects_audit_if_before_run(self) -> None:
        """Copied workflow with if:false BEFORE audit run must be rejected."""
        previous, tmp = self._mutated_fixture_with_before_run_attribute(
            "pip_audit", "if: false"
        )
        try:
            with self.assertRaises(
                AssertionError, msg="disabled audit before run must be rejected"
            ):
                RequirementPinTests().test_quality_workflow_audits_requirements_and_covers_operations_people()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()

    def test_workflow_rejects_audit_continue_before_run(self) -> None:
        """Copied workflow with continue-on-error BEFORE audit must be rejected."""
        previous, tmp = self._mutated_fixture_with_before_run_attribute(
            "pip_audit", "continue-on-error: true"
        )
        try:
            with self.assertRaises(
                AssertionError, msg="nonblocking audit before run must be rejected"
            ):
                RequirementPinTests().test_quality_workflow_audits_requirements_and_covers_operations_people()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()

    def test_workflow_rejects_guard_if_before_run(self) -> None:
        """Copied workflow with if:false BEFORE guard run must be rejected."""
        previous, tmp = self._mutated_fixture_with_before_run_attribute(
            "scripts.tests_requirement_security", "if: false"
        )
        try:
            with self.assertRaises(
                AssertionError, msg="disabled guard before run must be rejected"
            ):
                RequirementPinTests().test_quality_workflow_executes_requirement_security_guard()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()

    def test_workflow_rejects_guard_continue_before_run(self) -> None:
        """Copied workflow with continue-on-error BEFORE guard must be rejected."""
        previous, tmp = self._mutated_fixture_with_before_run_attribute(
            "scripts.tests_requirement_security", "continue-on-error: true"
        )
        try:
            with self.assertRaises(
                AssertionError, msg="nonblocking guard before run must be rejected"
            ):
                RequirementPinTests().test_quality_workflow_executes_requirement_security_guard()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()

    def _mutated_fixture_with_leading_if(
        self, target: str
    ) -> tuple[object, tempfile.TemporaryDirectory[str]]:
        """Copy valid pins plus workflow whose target step LEADS with '- if: false'.

        The step's first mapping key is the sequence-item key `if: false`
        with `run:` on the following line (valid YAML: `- if: false`
        followed by an indented `run:`). The real guard must reject the
        disabled step even though no attribute follows the run: key.
        """
        workflow = (ROOT / ".github" / "workflows" / "quality.yml").read_text(
            encoding="utf-8"
        )
        line = next(
            value
            for value in workflow.splitlines()
            if "- run:" in value and target in value
        )
        spaces = " " * (len(line) - len(line.lstrip(" ")))
        command = line.strip().removeprefix("- ")
        replacement = spaces + "- if: false\n" + spaces + "  " + command
        mutated = workflow.replace(line, replacement, 1)
        self.assertNotEqual(workflow, mutated)
        _, previous, tmp = self._mutated_fixture_root(mutated)
        return previous, tmp

    def test_workflow_rejects_audit_leading_if(self) -> None:
        """Copied workflow with '- if: false' leading audit step must be rejected."""
        previous, tmp = self._mutated_fixture_with_leading_if("pip_audit")
        try:
            with self.assertRaises(
                AssertionError, msg="leading-if audit must be rejected"
            ):
                RequirementPinTests().test_quality_workflow_audits_requirements_and_covers_operations_people()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()

    def test_workflow_rejects_guard_leading_if(self) -> None:
        """Copied workflow with '- if: false' leading guard step must be rejected."""
        previous, tmp = self._mutated_fixture_with_leading_if(
            "scripts.tests_requirement_security"
        )
        try:
            with self.assertRaises(
                AssertionError, msg="leading-if guard must be rejected"
            ):
                RequirementPinTests().test_quality_workflow_executes_requirement_security_guard()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()

    def _assert_execution_boundary_rejected(self, target: str, mode: str) -> None:
        """Call the real guard against valid but non-executing copied input."""
        workflow = (ROOT / ".github/workflows/quality.yml").read_text(encoding="utf-8")
        if mode == "printed":
            line = next(row for row in workflow.splitlines() if "- run:" in row and target in row)
            command = line.split("run:", 1)[1].strip()
            printed = 'python -c "print(\'' + command + '\')"'
            mutated = workflow.replace(line, line.split("run:", 1)[0] + "run: " + printed, 1)
            document = yaml.safe_load(mutated)
            self.assertTrue(any(step.get("run") == printed for step in document["jobs"]["tests"]["steps"]))
        elif mode == "disabled-job":
            mutated = workflow.replace("  tests:\n", "  tests:\n    if: false\n", 1)
            self.assertIs(yaml.safe_load(mutated)["jobs"]["tests"]["if"], False)
        elif mode == "foreign-install":
            line = next(row for row in workflow.splitlines() if "- run: python -m pip install -r requirements.txt" in row)
            mutated = workflow.replace(line + "\n", "", 1)
            other_job = "jobs:\n  separate_install:\n    runs-on: ubuntu-latest\n    steps:\n      - run: python -m pip install -r requirements.txt\n"
            mutated = mutated.replace("jobs:\n", other_job, 1)
            document = yaml.safe_load(mutated)
            self.assertIn("separate_install", document["jobs"])
            self.assertFalse(any(step.get("run") == "python -m pip install -r requirements.txt" for step in document["jobs"]["tests"]["steps"]))
        elif mode == "early-guard":
            line = next(row for row in workflow.splitlines() if "- run: python -m unittest scripts.tests_requirement_security" in row)
            quality = next(row for row in workflow.splitlines() if "- run: python -m pip install -r deploy/quality-requirements.txt" in row)
            mutated = workflow.replace(line + "\n", "", 1)
            mutated = mutated.replace(quality, line + "\n" + quality, 1)
            self.assertIsInstance(yaml.safe_load(mutated)["jobs"]["tests"]["steps"], list)
        else:
            raise ValueError("Unsupported copied-workflow mode")
        self.assertNotEqual(workflow, mutated)
        _, previous, temporary = self._mutated_fixture_root(mutated)
        try:
            case = RequirementPinTests()
            method = (case.test_quality_workflow_executes_requirement_security_guard
                      if target == "scripts.tests_requirement_security"
                      else case.test_quality_workflow_audits_requirements_and_covers_operations_people)
            with self.assertRaises(AssertionError, msg="A printed command or disabled job cannot satisfy an executing CI gate"):
                method()
        finally:
            globals()["ROOT"] = previous
            temporary.cleanup()

    def test_printed_audit_is_not_an_invocation(self) -> None:
        """Printing the complete audit command must not satisfy the real guard."""
        self._assert_execution_boundary_rejected("pip_audit", "printed")

    def test_printed_guard_is_not_an_invocation(self) -> None:
        """Printing the complete unittest command must not satisfy the guard."""
        self._assert_execution_boundary_rejected("scripts.tests_requirement_security", "printed")

    def test_disabled_job_cannot_supply_audit(self) -> None:
        """An audit step in a disabled owning job is not an unconditional gate."""
        self._assert_execution_boundary_rejected("pip_audit", "disabled-job")

    def test_disabled_job_cannot_supply_guard(self) -> None:
        """A guard step in a disabled owning job cannot guard the workflow."""
        self._assert_execution_boundary_rejected("scripts.tests_requirement_security", "disabled-job")

    def test_other_job_cannot_supply_runtime_install(self) -> None:
        """A separate job's installation cannot satisfy this guard's runtime."""
        self._assert_execution_boundary_rejected("scripts.tests_requirement_security", "foreign-install")

    def test_guard_must_follow_quality_install(self) -> None:
        """The PyYAML-using guard must run after quality dependencies install."""
        self._assert_execution_boundary_rejected("scripts.tests_requirement_security", "early-guard")

    def _mutated_fixture_with_shell(
        self, target: str, scope: str
    ) -> tuple[object, tempfile.TemporaryDirectory[str]]:
        """Copy valid pins plus workflow with echo {0} shell override at scope.

        Scopes mirror the parent shell matrix: step.shell on the target
        step, jobs.tests defaults.run.shell, and top-level
        defaults.run.shell. The mutated run argv is preserved byte for
        byte; the copied fixture is DATA ONLY parsed by the real guard,
        never executed as a shell command.
        """
        workflow = (ROOT / ".github" / "workflows" / "quality.yml").read_text(
            encoding="utf-8"
        )
        if scope == "step":
            line = next(
                value
                for value in workflow.splitlines()
                if "- run:" in value and target in value
            )
            spaces = " " * (len(line) - len(line.lstrip(" ")))
            mutated = workflow.replace(
                line, line + "\n" + spaces + "  shell: echo {0}", 1
            )
            document = yaml.safe_load(mutated)
            match = [
                step
                for step in document["jobs"]["tests"]["steps"]
                if isinstance(step.get("run"), str) and target in step["run"]
            ]
            assert match and match[0].get("shell") == "echo {0}"
        elif scope == "job":
            mutated = workflow.replace(
                "  tests:\n",
                "  tests:\n    defaults:\n      run:\n        shell: echo {0}\n",
                1,
            )
            document = yaml.safe_load(mutated)
            assert document["jobs"]["tests"]["defaults"]["run"]["shell"] == "echo {0}"
        elif scope == "workflow":
            mutated = workflow.replace(
                "jobs:\n",
                "defaults:\n  run:\n    shell: echo {0}\njobs:\n",
                1,
            )
            document = yaml.safe_load(mutated)
            assert document["defaults"]["run"]["shell"] == "echo {0}"
        else:
            raise ValueError("Unsupported shell scope")
        self.assertNotEqual(workflow, mutated)
        _, previous, tmp = self._mutated_fixture_root(mutated)
        return previous, tmp

    def test_workflow_rejects_audit_step_shell(self) -> None:
        """Copied workflow with echo {0} step shell on audit must be rejected."""
        previous, tmp = self._mutated_fixture_with_shell("pip_audit", "step")
        try:
            with self.assertRaises(
                AssertionError, msg="audit step shell override must be rejected"
            ):
                RequirementPinTests().test_quality_workflow_audits_requirements_and_covers_operations_people()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()

    def test_workflow_rejects_audit_job_default_shell(self) -> None:
        """Copied workflow with echo {0} job default shell for audit must be rejected."""
        previous, tmp = self._mutated_fixture_with_shell("pip_audit", "job")
        try:
            with self.assertRaises(
                AssertionError, msg="audit job default shell must be rejected"
            ):
                RequirementPinTests().test_quality_workflow_audits_requirements_and_covers_operations_people()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()

    def test_workflow_rejects_audit_workflow_default_shell(self) -> None:
        """Copied workflow with echo {0} workflow default shell for audit must be rejected."""
        previous, tmp = self._mutated_fixture_with_shell("pip_audit", "workflow")
        try:
            with self.assertRaises(
                AssertionError, msg="audit workflow default shell must be rejected"
            ):
                RequirementPinTests().test_quality_workflow_audits_requirements_and_covers_operations_people()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()

    def test_workflow_rejects_guard_step_shell(self) -> None:
        """Copied workflow with echo {0} step shell on guard must be rejected."""
        previous, tmp = self._mutated_fixture_with_shell(
            "scripts.tests_requirement_security", "step"
        )
        try:
            with self.assertRaises(
                AssertionError, msg="guard step shell override must be rejected"
            ):
                RequirementPinTests().test_quality_workflow_executes_requirement_security_guard()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()

    def test_workflow_rejects_guard_job_default_shell(self) -> None:
        """Copied workflow with echo {0} job default shell for guard must be rejected."""
        previous, tmp = self._mutated_fixture_with_shell(
            "scripts.tests_requirement_security", "job"
        )
        try:
            with self.assertRaises(
                AssertionError, msg="guard job default shell must be rejected"
            ):
                RequirementPinTests().test_quality_workflow_executes_requirement_security_guard()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()

    def test_workflow_rejects_guard_workflow_default_shell(self) -> None:
        """Copied workflow with echo {0} workflow default shell for guard must be rejected."""
        previous, tmp = self._mutated_fixture_with_shell(
            "scripts.tests_requirement_security", "workflow"
        )
        try:
            with self.assertRaises(
                AssertionError, msg="guard workflow default shell must be rejected"
            ):
                RequirementPinTests().test_quality_workflow_executes_requirement_security_guard()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()

    def test_other_job_shell_does_not_break_required_gates(self) -> None:
        """A foreign job's own echo {0} shell must not break the required gates.

        Positive scoping control: an unrelated job may carry its own
        defaults.run.shell without supplying gates or failing the
        required jobs.tests audit and guard.
        """
        workflow = (ROOT / ".github" / "workflows" / "quality.yml").read_text(
            encoding="utf-8"
        )
        other_job = (
            "jobs:\n"
            "  unrelated_shell_job:\n"
            "    runs-on: ubuntu-latest\n"
            "    defaults:\n"
            "      run:\n"
            "        shell: echo {0}\n"
            "    steps:\n"
            "      - run: echo hello\n"
        )
        mutated = workflow.replace("jobs:\n", other_job, 1)
        self.assertNotEqual(workflow, mutated)
        document = yaml.safe_load(mutated)
        assert (
            document["jobs"]["unrelated_shell_job"]["defaults"]["run"]["shell"]
            == "echo {0}"
        )
        assert "defaults" not in document["jobs"]["tests"]
        _, previous, tmp = self._mutated_fixture_root(mutated)
        try:
            RequirementPinTests().test_quality_workflow_audits_requirements_and_covers_operations_people()
            RequirementPinTests().test_quality_workflow_executes_requirement_security_guard()
        finally:
            globals()["ROOT"] = previous
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
