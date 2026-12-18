# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""Package and repository validators, fuzzed (ROADMAP 28.2).

Each validator gets arbitrary input (it must never raise), what it accepts
must meet its documented rule, and inputs generated from its own grammar
must be accepted -- a validator that refuses everything fails too.
"""

# pylint: disable=protected-access

import asyncio
import posixpath
from urllib.parse import urlparse

from hypothesis import assume, example, given
from hypothesis import strategies as st

from src.sysmanage_agent.operations import (
    package_name_guard,
    package_removal_guard,
    repository_files,
    repository_input,
    update_scan_check,
)
from tests.fuzz.fuzz_support import json_values, text

MANAGERS = ["apt", "apt-get", "dnf", "yum", "zypper", "pacman", "apk", "brew",
            "pkg", "pkg_add", "pkgin", "snap", "flatpak", "winget", "choco",
            "auto"]  # fmt: skip
managers = st.one_of(st.none(), st.sampled_from(MANAGERS), json_values)
names = st.one_of(text, json_values)

# ----------------------------------------------------------- package names


@given(names, managers)
@example("a/b", ["apt"])
@example("pkg\n", None)
@example("-o", "apt")
@example("https://evil/x.rpm", "dnf")
def test_an_accepted_package_name_is_only_a_name(name, manager):
    if package_name_guard.package_name_problem(name, manager) is not None:
        return
    assert isinstance(name, str) and 0 < len(name) <= 256
    assert name[0] not in "-./"
    assert ".." not in name and "://" not in name
    assert not any(char.isspace() or ord(char) < 32 for char in name)
    assert not package_name_guard._PACKAGE_FILE.search(name)
    if "/" in name:
        assert manager in (None, "auto") or manager in package_name_guard.SLASH_MANAGERS


@given(
    st.from_regex(r"\A[a-z0-9][a-z0-9+_-]{0,40}\Z"),
    st.one_of(st.none(), st.sampled_from(MANAGERS)),
)
def test_a_plain_package_name_is_accepted(name, manager):
    assert package_name_guard.package_name_problem(name, manager) is None


@given(st.from_regex(r"\A[a-z0-9][a-z0-9_-]{0,20}/[a-z0-9][a-z0-9_-]{0,20}\Z"))
def test_a_slash_name_is_accepted_where_the_manager_has_them(name):
    for manager in sorted(package_name_guard.SLASH_MANAGERS):
        assert package_name_guard.package_name_problem(name, manager) is None


@given(names)
def test_an_accepted_update_label_is_one_printable_line(label):
    if package_name_guard.label_problem(label) is not None:
        return
    assert label[0] not in "-./" and ".." not in label
    assert all(32 <= ord(char) < 127 for char in label)


@given(st.from_regex(r"\A[A-Za-z0-9][A-Za-z0-9 ()-]{0,60}\Z"))
def test_a_macos_update_title_is_accepted(label):
    assert package_name_guard.label_problem(label) is None


@given(json_values)
def test_the_package_list_check_never_raises(packages):
    problem = package_name_guard.package_list_problem(packages)
    if problem is None:
        assert isinstance(packages, list)
        assert all(isinstance(package, dict) for package in packages)


# ---------------------------------------------------------- protected names

_DECORATIONS = [
    "{}", "{}:amd64", "{}=1.2-3", "{}-1.9.15p5", "{}.x86_64", "{}.noarch",
    "{}-1.9.5-1.el9.x86_64", "main/{}", "user/tap/{}", "{}.aarch64",
]  # fmt: skip


@given(names)
def test_the_protected_package_check_never_raises(name):
    found = package_removal_guard.protected_package(name)
    assert found is None or isinstance(found, str)


@given(
    st.sampled_from(sorted(package_removal_guard._PROTECTED)),
    st.sampled_from(_DECORATIONS),
    st.booleans(),
)
@example("sudo", "{}.x86_64", False)
@example("openssh-server", "{}.aarch64", True)
def test_every_form_of_a_protected_package_is_caught(base, decoration, upper):
    name = decoration.format(base.upper() if upper else base)
    assert package_removal_guard.protected_package(name) is not None, name


@given(st.from_regex(r"\Aclam[a-z]{0,8}(?:-\d{1,3}(?:\.\d{1,3}){0,2})?\Z"))
def test_an_ordinary_package_may_be_removed(name):
    assert package_removal_guard.protected_package(name) is None


# ------------------------------------------------------------- repositories


def _one_line(value):
    return all(ord(char) >= 32 or char == "\t" for char in value)


@given(names)
@example("deb [trusted=yes] http://h/ ./")
@example("deb [ allow-insecure=yes ] http://h/ x")
def test_an_accepted_apt_repository_is_signed_and_one_line(identifier):
    if repository_input.apt_repository_problem(identifier) is not None:
        return
    assert _one_line(identifier)
    options = identifier.partition("[")[2].partition("]")[0].lower()
    for unsafe in repository_input._UNSAFE_DEB_OPTIONS:
        assert unsafe + "=" not in options.replace(" ", "")


@given(
    st.from_regex(r"\Appa:[a-z0-9][a-z0-9.+-]{0,20}/[a-z0-9][a-z0-9._+-]{0,20}\Z")
    | st.builds(
        "deb https://{}.example/{} {} main".format,
        st.from_regex(r"\A[a-z][a-z0-9]{0,15}\Z"),
        st.from_regex(r"\A[a-z0-9]{0,15}\Z"),
        st.from_regex(r"\A[a-z][a-z0-9-]{0,15}\Z"),
    )
)
def test_a_ppa_or_signed_deb_line_is_accepted(identifier):
    assert repository_input.apt_repository_problem(identifier) is None


@given(names)
def test_an_accepted_repository_id_is_a_plain_name(name):
    if repository_input.repo_id_problem(name) is None:
        assert name[0] not in "-." and _one_line(name)
        assert not any(char.isspace() or char == "/" for char in name)
    if repository_input.copr_problem(name) is None:
        assert ".." not in name and name[0] != "-" and "/" in name
    if repository_input.tap_problem(name) is None:
        assert name.count("/") == 1 and ".." not in name and name[0] != "-"


@given(st.from_regex(r"\A[A-Za-z0-9_][A-Za-z0-9_.:@+-]{0,60}\Z"))
def test_a_plain_repository_id_is_accepted(name):
    assert repository_input.repo_id_problem(name) is None


@given(
    st.from_regex(
        r"\A@?[A-Za-z0-9_][A-Za-z0-9_-]{0,20}/[A-Za-z0-9_][A-Za-z0-9_+-]{0,20}\Z"
    )
)
def test_a_copr_project_is_accepted(name):
    assert repository_input.copr_problem(name) is None


@given(
    st.from_regex(r"\A[A-Za-z0-9][A-Za-z0-9_-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_-]{0,40}\Z")
)
def test_a_homebrew_tap_is_accepted(tap):
    assert repository_input.tap_problem(tap) is None


@given(names)
@example("http://[x")
@example("http://[::1")
@example("https://h/?ssl_verify=no")
def test_an_accepted_zypper_url_is_plain_https(url):
    if repository_input.zypper_url_problem(url) is not None:
        return
    parsed = urlparse(url)
    assert parsed.scheme in ("http", "https") and parsed.hostname
    assert "?" not in url and "#" not in url
    assert not any(char.isspace() for char in url)


@given(
    st.builds(
        "https://{}.example.org/{}".format,
        st.from_regex(r"\A[a-z][a-z0-9-]{0,20}\Z"),
        st.from_regex(r"\A[A-Za-z0-9_./-]{0,40}\Z"),
    )
)
def test_a_plain_https_repository_url_is_accepted(url):
    assert repository_input.zypper_url_problem(url) is None


@given(names)
@example("//etc/apt/sources.list.d/x.list")
@example("/etc/apt/sources.list.d/../../shadow.list")
@example("/etc/apt/sources.list.d/-x.list")
def test_an_accepted_repository_file_is_inside_a_repository_directory(path):
    if repository_files.repository_path_problem(path) is not None:
        return
    assert posixpath.normpath(path) == path
    if path not in repository_files.REPO_FILES:
        directory, name = posixpath.split(path)
        assert directory in repository_files.REPO_DIRS
        assert name[0] not in "-." and "/" not in name


@given(
    st.sampled_from(repository_files.REPO_DIRS),
    st.from_regex(r"\A[A-Za-z0-9][A-Za-z0-9_.-]{0,40}\Z"),
    st.sampled_from([".list", ".sources", ".repo", ".conf"]),
)
def test_a_repository_file_in_its_directory_is_accepted(directory, stem, suffix):
    path = f"{directory}/{stem}{suffix}"
    assume(not posixpath.islink(path) and ".." not in stem)
    assert repository_files.repository_path_problem(path) is None


# ---------------------------------------------------------- update requests

package_entries = st.lists(
    st.fixed_dictionaries(
        {},
        optional={
            "package_name": names,
            "name": names,
            "package_manager": st.one_of(
                st.sampled_from(MANAGERS + ["syspatch"]), names
            ),
        },
    ),
    max_size=8,
)


@given(json_values)
def test_remembering_any_scan_never_raises(info):
    try:
        update_scan_check.remember(info)
    finally:
        update_scan_check.forget()


@given(package_entries, package_entries)
@example([], [{"package_manager": []}])
def test_only_what_the_scan_listed_is_applied(scan, request_list):
    update_scan_check.forget()
    try:
        listed, refused = asyncio.run(
            update_scan_check.split(request_list, lambda: {"available_updates": scan})
        )
    finally:
        update_scan_check.forget()
    known = {update_scan_check._key(entry) for entry in scan}
    assert len(listed) + len(refused) == len(request_list)
    for entry in listed:
        assert (
            update_scan_check._unnamed(entry) or update_scan_check._key(entry) in known
        )
