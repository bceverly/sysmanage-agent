# Copyright (c) 2024-2026 Bryan Everly
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0).
# See the LICENSE file in the project root for the full terms.

"""
User account and group management operations module for SysManage agent.
Handles creating users and groups on all supported platforms.
"""

import asyncio
import base64
import logging
import platform
from typing import Any, Dict, Optional

from src.i18n import _
from src.sysmanage_agent.core import root_helper
from src.sysmanage_agent.core.agent_privileges import elevate
from src.sysmanage_agent.operations import account_protection, account_validation
from src.sysmanage_agent.operations.busybox_accounts import busybox_argv

# Module-level constants for repeated error messages
_UNSUPPORTED_PLATFORM = _("Unsupported platform: %s")
_USER_AND_GROUP_DELETED = _("User %s and default group deleted successfully")
_USER_DELETED_GROUP_FAILED = _("User %s deleted but default group deletion failed: %s")


# PowerShell treats the typographic single quotes as quotes too.
_PS_QUOTES = ("'", "\u2018", "\u2019", "\u201a", "\u201b")


def _ps_literal(value: str) -> str:
    """``value`` as a single-quoted PowerShell string: nothing in it runs."""
    for quote in _PS_QUOTES:
        value = value.replace(quote, quote * 2)
    return "'" + value + "'"


class UserAccountOperations:
    """Handles user account and group management across different platforms."""

    def __init__(self, agent_instance):
        """Initialize user account operations with agent instance."""
        self.agent = agent_instance
        self.logger = logging.getLogger(__name__)
        self.system_platform = platform.system()

    async def create_host_user(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Create a new user account on the host.
        After creation, sends an updated user access list to the server.
        """
        username = parameters.get("username")
        if not username:
            return {"success": False, "error": _("Username is required")}
        refused = self._new_user_refusal(parameters)
        if refused:
            self.logger.warning(
                _("Refused to create user account: %s"), refused["error"]
            )
            return refused

        self.logger.info("Creating user account: %s", username)

        try:
            # Dispatch to platform-specific handler
            if self.system_platform == "Linux":
                result = await self._create_linux_user(parameters)
            elif self.system_platform == "Darwin":
                result = await self._create_macos_user(parameters)
            elif self.system_platform == "Windows":
                result = await self._create_windows_user(parameters)
            elif self.system_platform == "FreeBSD":
                result = await self._create_freebsd_user(parameters)
            elif self.system_platform in ["OpenBSD", "NetBSD"]:
                result = await self._create_openbsd_netbsd_user(parameters)
            else:
                return {
                    "success": False,
                    "error": _UNSUPPORTED_PLATFORM % self.system_platform,
                }

            # If user was created successfully, send updated user list to server
            if result.get("success"):
                self.logger.info(
                    "User %s created successfully, sending updated user list",
                    username,
                )
                await self.agent.update_user_access()

            return result

        except Exception as error:
            self.logger.error(_("Failed to create user %s: %s"), username, error)
            return {"success": False, "error": str(error)}

    async def create_host_group(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Create a new group on the host.
        After creation, sends an updated user access list to the server.
        """
        group_name = parameters.get("group_name")
        if not group_name:
            return {"success": False, "error": _("Group name is required")}
        refused = account_validation.check_new_group(parameters, self.system_platform)
        if refused:
            self.logger.warning(_("Refused to create group: %s"), refused["error"])
            return refused

        self.logger.info("Creating group: %s", group_name)

        try:
            # Dispatch to platform-specific handler
            if self.system_platform == "Linux":
                result = await self._create_linux_group(parameters)
            elif self.system_platform == "Darwin":
                result = await self._create_macos_group(parameters)
            elif self.system_platform == "Windows":
                result = await self._create_windows_group(parameters)
            elif self.system_platform == "FreeBSD":
                result = await self._create_freebsd_group(parameters)
            elif self.system_platform in ["OpenBSD", "NetBSD"]:
                result = await self._create_openbsd_netbsd_group(parameters)
            else:
                return {
                    "success": False,
                    "error": _UNSUPPORTED_PLATFORM % self.system_platform,
                }

            # If group was created successfully, send updated user list to server
            if result.get("success"):
                self.logger.info(
                    "Group %s created successfully, sending updated user list",
                    group_name,
                )
                await self.agent.update_user_access()

            return result

        except Exception as error:
            self.logger.error(_("Failed to create group %s: %s"), group_name, error)
            return {"success": False, "error": str(error)}

    async def delete_host_user(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Delete a user account from the host.
        After deletion, sends an updated user access list to the server.
        """
        username = parameters.get("username")
        if not username:
            return {"success": False, "error": _("Username is required")}
        refused = account_validation.check_name(
            username, self.system_platform
        ) or account_protection.check_delete_user(username, self.system_platform)
        if refused:
            self.logger.warning(
                _("Refused to delete user account: %s"), refused["error"]
            )
            return refused
        if account_protection.group_protected(username, self.system_platform):
            # Its same-named group is a protected one: keep it.
            parameters = {**parameters, "delete_default_group": False}

        self.logger.info("Deleting user account: %s", username)

        try:
            # Dispatch to platform-specific handler
            if self.system_platform == "Linux":
                result = await self._delete_linux_user(parameters)
            elif self.system_platform == "Darwin":
                result = await self._delete_macos_user(parameters)
            elif self.system_platform == "Windows":
                result = await self._delete_windows_user(parameters)
            elif self.system_platform == "FreeBSD":
                result = await self._delete_freebsd_user(parameters)
            elif self.system_platform in ["OpenBSD", "NetBSD"]:
                result = await self._delete_openbsd_netbsd_user(parameters)
            else:
                return {
                    "success": False,
                    "error": _UNSUPPORTED_PLATFORM % self.system_platform,
                }

            # If user was deleted successfully, send updated user list to server
            if result.get("success"):
                self.logger.info(
                    "User %s deleted successfully, sending updated user list",
                    username,
                )
                await self.agent.update_user_access()

            return result

        except Exception as error:
            self.logger.error(_("Failed to delete user %s: %s"), username, error)
            return {"success": False, "error": str(error)}

    async def delete_host_group(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """
        Delete a group from the host.
        After deletion, sends an updated user access list to the server.
        """
        group_name = parameters.get("group_name")
        if not group_name:
            return {"success": False, "error": _("Group name is required")}
        refused = account_validation.check_name(
            group_name, self.system_platform, group=True
        ) or account_protection.check_delete_group(group_name, self.system_platform)
        if refused:
            self.logger.warning(_("Refused to delete group: %s"), refused["error"])
            return refused

        self.logger.info("Deleting group: %s", group_name)

        try:
            # Dispatch to platform-specific handler
            if self.system_platform == "Linux":
                result = await self._delete_linux_group(parameters)
            elif self.system_platform == "Darwin":
                result = await self._delete_macos_group(parameters)
            elif self.system_platform == "Windows":
                result = await self._delete_windows_group(parameters)
            elif self.system_platform == "FreeBSD":
                result = await self._delete_freebsd_group(parameters)
            elif self.system_platform in ["OpenBSD", "NetBSD"]:
                result = await self._delete_openbsd_netbsd_group(parameters)
            else:
                return {
                    "success": False,
                    "error": _UNSUPPORTED_PLATFORM % self.system_platform,
                }

            # If group was deleted successfully, send updated user list to server
            if result.get("success"):
                self.logger.info(
                    "Group %s deleted successfully, sending updated user list",
                    group_name,
                )
                await self.agent.update_user_access()

            return result

        except Exception as error:
            self.logger.error(_("Failed to delete group %s: %s"), group_name, error)
            return {"success": False, "error": str(error)}

    def _new_user_refusal(self, parameters: Dict[str, Any]) -> Any:
        """Why a create_host_user is refused, or None (ROADMAP 28.2): the
        name/id/full-name rules, never an administrative primary group, and
        where the agent runs useradd/dscl itself (no root helper), the
        helper's shell and home rules too."""
        system = self.system_platform
        refused = account_validation.check_new_user(
            parameters, system
        ) or account_protection.check_primary_group(parameters, system)
        if refused or system == "Windows" or root_helper.available():
            return refused
        return account_protection.check_direct_user(parameters, system)

    # ========== Linux User/Group Creation ==========

    async def _create_linux_user(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Create a user on Linux using useradd."""
        username = parameters["username"]
        if root_helper.available():
            return await self._add_user_through_helper(username)
        cmd = ["useradd"]

        # Add optional parameters
        if parameters.get("uid"):
            cmd.extend(["-u", str(parameters["uid"])])

        if parameters.get("primary_group"):
            cmd.extend(["-g", parameters["primary_group"]])

        if parameters.get("home_directory"):
            cmd.extend(["-d", parameters["home_directory"]])

        if parameters.get("shell"):
            cmd.extend(["-s", parameters["shell"]])

        if parameters.get("full_name"):
            cmd.extend(["-c", parameters["full_name"]])

        if parameters.get("create_home_dir", True):
            cmd.append("-m")

        cmd.append(username)

        return await self._run_command(cmd, f"create user {username}")

    async def _create_linux_group(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Create a group on Linux using groupadd."""
        group_name = parameters["group_name"]
        cmd = ["groupadd"]

        if parameters.get("gid"):
            cmd.extend(["-g", str(parameters["gid"])])

        cmd.append(group_name)

        return await self._run_command(cmd, f"create group {group_name}")

    # ========== macOS User/Group Creation ==========

    async def _create_macos_user(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Create a user on macOS using dscl and createhomedir."""
        username = parameters["username"]

        try:
            # dscl create on a name or uid that is taken rewrites that
            # account instead of failing (ROADMAP 28.2): refuse both.
            uid = await self._free_macos_id(
                "/Users", "UniqueID", username, parameters.get("uid"), 501
            )

            # Create the user record
            user_path = f"/Users/{username}"

            # Create user
            await self._dscl_or_raise(["create", user_path])

            # Set UserShell
            shell = parameters.get("shell", "/bin/zsh")
            await self._dscl_or_raise(["create", user_path, "UserShell", shell])

            # Set RealName (full name)
            full_name = parameters.get("full_name", username)
            await self._dscl_or_raise(["create", user_path, "RealName", full_name])

            # Set UniqueID
            await self._dscl_or_raise(["create", user_path, "UniqueID", str(uid)])

            # Set PrimaryGroupID (default to staff group = 20)
            primary_group = parameters.get("primary_group")
            gid = 20  # Default staff group
            if primary_group:
                # Try to look up the group GID
                try:
                    gid_result = await self._run_command_capture(
                        [
                            "dscl",
                            ".",
                            "read",
                            f"/Groups/{primary_group}",
                            "PrimaryGroupID",
                        ]
                    )
                    if gid_result.get("success"):
                        gid = int(gid_result["output"].split()[-1])
                except (ValueError, IndexError):
                    gid = 20  # unreadable answer: keep the staff default
                if gid == 0:  # wheel: never a primary group (ROADMAP 28.2)
                    raise RuntimeError(_("Refused: not a valid primary group"))
            await self._dscl_or_raise(["create", user_path, "PrimaryGroupID", str(gid)])

            # Set NFSHomeDirectory
            home_dir = parameters.get("home_directory", f"/Users/{username}")
            await self._dscl_or_raise(
                ["create", user_path, "NFSHomeDirectory", home_dir]
            )

            # Create home directory if requested
            if parameters.get("create_home_dir", True):
                home = await self._run_command(
                    ["createhomedir", "-c", "-u", username],
                    f"create home directory for {username}",
                )
                if not home.get("success"):
                    raise RuntimeError(home.get("error") or "createhomedir")

            return {
                "success": True,
                "message": _("User %s created successfully") % username,
            }

        except Exception as error:
            self.logger.error(_("Failed to create macOS user %s: %s"), username, error)
            return {"success": False, "error": str(error)}

    async def _create_macos_group(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Create a group on macOS using dscl."""
        group_name = parameters["group_name"]

        try:
            gid = await self._free_macos_id(
                "/Groups", "PrimaryGroupID", group_name, parameters.get("gid"), 1000
            )

            group_path = f"/Groups/{group_name}"

            # Create the group
            await self._dscl_or_raise(["create", group_path])

            # Set PrimaryGroupID
            await self._dscl_or_raise(
                ["create", group_path, "PrimaryGroupID", str(gid)]
            )

            return {
                "success": True,
                "message": _("Group %s created successfully") % group_name,
            }

        except Exception as error:
            self.logger.error(
                _("Failed to create macOS group %s: %s"), group_name, error
            )
            return {"success": False, "error": str(error)}

    async def _macos_ids(self, folder: str, attribute: str) -> Dict[str, int]:
        """Every record in a dscl folder, name to id; raises when dscl cannot
        list them (the checks that use this fail closed)."""
        result = await self._run_command_capture(
            ["dscl", ".", "list", folder, attribute]
        )
        if not result.get("success"):
            raise RuntimeError(_("Could not list the existing accounts"))
        ids: Dict[str, int] = {}
        for line in str(result.get("output") or "").splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[-1].lstrip("-").isdigit():
                ids[parts[0]] = int(parts[-1])
        return ids

    async def _free_macos_id(
        self, folder: str, attribute: str, name: str, wanted: Any, first: int
    ) -> int:
        """The id for a new macOS record: the one asked for, or the first
        free one from ``first``; raises when the name or the id is taken."""
        ids = await self._macos_ids(folder, attribute)
        if name in ids:
            raise RuntimeError(_("An account named %s already exists") % name)
        taken = set(ids.values())
        if wanted:
            if int(wanted) in taken:
                raise RuntimeError(_("The id %s is already in use") % wanted)
            return int(wanted)
        candidate = first
        while candidate in taken:
            candidate += 1
        return candidate

    async def _dscl_or_raise(self, args: list) -> Dict[str, Any]:
        """``_run_dscl_command``, raising when dscl fails: a failed step of a
        create must fail the create, never end in "created successfully"
        (GAP G-3)."""
        result = await self._run_dscl_command(args)
        if not result.get("success"):
            raise RuntimeError(result.get("error") or "dscl " + " ".join(args))
        return result

    async def _run_dscl_command(self, args: list) -> Dict[str, Any]:
        """Run a dscl command on macOS."""
        cmd = ["dscl", "."] + args
        return await self._run_command(cmd, f"dscl {' '.join(args)}")

    # ========== Windows User/Group Creation ==========

    async def _create_windows_user(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Create a user on Windows using net user command."""
        username = parameters["username"]
        password = parameters.get("password")

        if not password:
            return {
                "success": False,
                "error": _("Password is required for Windows user creation"),
            }

        if not isinstance(password, str):
            return {"success": False, "error": _("Invalid password")}

        # The password goes in on stdin (base64 UTF-8, so no console code
        # page can mangle it), never on a command line any process can list
        # (ROADMAP 28.2).  New-LocalUser joins no group, so add Users
        # (S-1-5-32-545) the way 'net user /add' did.
        script = (
            "$ErrorActionPreference = 'Stop'; "
            "$plain = [Text.Encoding]::UTF8.GetString("
            "[Convert]::FromBase64String([Console]::In.ReadLine())); "
            "$secret = ConvertTo-SecureString -String $plain -AsPlainText -Force; "
            f"$user = New-LocalUser -Name {_ps_literal(username)} -Password $secret"
        )
        if parameters.get("full_name"):
            script += f" -FullName {_ps_literal(str(parameters['full_name']))}"
        script += "; Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $user"
        result = await self._run_command(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            f"create user {username}",
            stdin_data=base64.b64encode(password.encode("utf-8")) + b"\n",
        )

        if not result.get("success"):
            return result

        # Handle additional flags
        if parameters.get("password_never_expires"):
            # wmic is gone from Windows 11 24H2 (2026-12-01).
            await self._run_command(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    f"Set-LocalUser -Name {_ps_literal(username)} "
                    "-PasswordNeverExpires $true",
                ],
                "set password never expires",
            )

        if parameters.get("user_must_change_password"):
            await self._run_command(
                ["net", "user", username, "/logonpasswordchg:yes"],
                "set must change password",
            )

        if parameters.get("account_disabled"):
            await self._run_command(
                ["net", "user", username, "/active:no"],
                "disable account",
            )

        return {
            "success": True,
            "message": _("User %s created successfully") % username,
        }

    async def _create_windows_group(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Create a group on Windows using net localgroup command."""
        group_name = parameters["group_name"]

        cmd = ["net", "localgroup", group_name, "/add"]

        if parameters.get("description"):
            cmd.extend(["/comment:" + parameters["description"]])

        return await self._run_command(cmd, f"create group {group_name}")

    # ========== FreeBSD User/Group Creation ==========

    async def _create_freebsd_user(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Create a user on FreeBSD using pw useradd."""
        username = parameters["username"]
        if root_helper.available():
            return await self._add_user_through_helper(username)
        cmd = ["pw", "useradd", username]

        if parameters.get("uid"):
            cmd.extend(["-u", str(parameters["uid"])])

        if parameters.get("primary_group"):
            cmd.extend(["-g", parameters["primary_group"]])

        if parameters.get("home_directory"):
            cmd.extend(["-d", parameters["home_directory"]])

        if parameters.get("shell"):
            cmd.extend(["-s", parameters["shell"]])

        if parameters.get("full_name"):
            cmd.extend(["-c", parameters["full_name"]])

        if parameters.get("create_home_dir", True):
            cmd.append("-m")

        return await self._run_command(cmd, f"create user {username}")

    async def _create_freebsd_group(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Create a group on FreeBSD using pw groupadd."""
        group_name = parameters["group_name"]
        cmd = ["pw", "groupadd", group_name]

        if parameters.get("gid"):
            cmd.extend(["-g", str(parameters["gid"])])

        return await self._run_command(cmd, f"create group {group_name}")

    # ========== OpenBSD/NetBSD User/Group Creation ==========

    async def _create_openbsd_netbsd_user(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Create a user on OpenBSD/NetBSD using useradd."""
        username = parameters["username"]
        if root_helper.available():
            return await self._add_user_through_helper(username)
        cmd = ["useradd"]

        if parameters.get("uid"):
            cmd.extend(["-u", str(parameters["uid"])])

        if parameters.get("primary_group"):
            cmd.extend(["-g", parameters["primary_group"]])

        if parameters.get("home_directory"):
            cmd.extend(["-d", parameters["home_directory"]])

        if parameters.get("shell"):
            cmd.extend(["-s", parameters["shell"]])

        if parameters.get("full_name"):
            cmd.extend(["-c", parameters["full_name"]])

        if parameters.get("create_home_dir", True):
            cmd.append("-m")

        cmd.append(username)

        return await self._run_command(cmd, f"create user {username}")

    async def _create_openbsd_netbsd_group(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Create a group on OpenBSD/NetBSD using groupadd."""
        group_name = parameters["group_name"]
        cmd = ["groupadd"]

        if parameters.get("gid"):
            cmd.extend(["-g", str(parameters["gid"])])

        cmd.append(group_name)

        return await self._run_command(cmd, f"create group {group_name}")

    # ========== Linux User/Group Deletion ==========

    async def _delete_linux_user(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Delete a user on Linux using userdel."""
        username = parameters["username"]
        delete_default_group = parameters.get("delete_default_group", True)

        # First delete the user
        cmd = ["userdel", username]
        result = await self._run_command(cmd, f"delete user {username}")

        if not result.get("success"):
            return result

        # If requested, also delete the user's default group (same name as user)
        if delete_default_group:
            # Check if the group exists before trying to delete it
            group_check = await self._run_command_capture(["getent", "group", username])
            if group_check.get("success"):
                group_result = await self._run_command(
                    ["groupdel", username], f"delete default group {username}"
                )
                if group_result.get("success"):
                    return {
                        "success": True,
                        "message": _USER_AND_GROUP_DELETED % username,
                    }
                # Group deletion failed but user was deleted - still return success
                self.logger.warning(
                    _USER_DELETED_GROUP_FAILED,
                    username,
                    group_result.get("error"),
                )

        return result

    async def _delete_linux_group(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Delete a group on Linux using groupdel."""
        group_name = parameters["group_name"]
        cmd = ["groupdel", group_name]

        return await self._run_command(cmd, f"delete group {group_name}")

    # ========== macOS User/Group Deletion ==========

    async def _delete_macos_user(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Delete a user on macOS using dscl."""
        username = parameters["username"]
        delete_default_group = parameters.get("delete_default_group", True)
        user_path = f"/Users/{username}"

        try:
            # Delete the user record
            result = await self._run_dscl_command(["delete", user_path])
            if not result.get("success"):
                return result

            # If requested, also delete the user's default group (same name as user)
            if delete_default_group:
                group_path = f"/Groups/{username}"
                # Check if the group exists
                group_check = await self._run_command_capture(
                    ["dscl", ".", "read", group_path]
                )
                if group_check.get("success"):
                    group_result = await self._run_dscl_command(["delete", group_path])
                    if group_result.get("success"):
                        return {
                            "success": True,
                            "message": _USER_AND_GROUP_DELETED % username,
                        }
                    # Group deletion failed but user was deleted - still return success
                    self.logger.warning(
                        _USER_DELETED_GROUP_FAILED,
                        username,
                        group_result.get("error"),
                    )

            return {
                "success": True,
                "message": _("User %s deleted successfully") % username,
            }

        except Exception as error:
            self.logger.error(_("Failed to delete macOS user %s: %s"), username, error)
            return {"success": False, "error": str(error)}

    async def _delete_macos_group(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Delete a group on macOS using dscl."""
        group_name = parameters["group_name"]
        group_path = f"/Groups/{group_name}"

        try:
            # Delete the group
            result = await self._run_dscl_command(["delete", group_path])
            if not result.get("success"):
                return result

            return {
                "success": True,
                "message": _("Group %s deleted successfully") % group_name,
            }

        except Exception as error:
            self.logger.error(
                _("Failed to delete macOS group %s: %s"), group_name, error
            )
            return {"success": False, "error": str(error)}

    # ========== Windows User/Group Deletion ==========

    async def _delete_windows_user(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Delete a user on Windows using net user command."""
        username = parameters["username"]
        cmd = ["net", "user", username, "/delete"]

        return await self._run_command(cmd, f"delete user {username}")

    async def _delete_windows_group(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Delete a group on Windows using net localgroup command."""
        group_name = parameters["group_name"]
        cmd = ["net", "localgroup", group_name, "/delete"]

        return await self._run_command(cmd, f"delete group {group_name}")

    # ========== FreeBSD User/Group Deletion ==========

    async def _delete_freebsd_user(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Delete a user on FreeBSD using pw userdel."""
        username = parameters["username"]
        delete_default_group = parameters.get("delete_default_group", True)

        # First delete the user
        cmd = ["pw", "userdel", username]
        result = await self._run_command(cmd, f"delete user {username}")

        if not result.get("success"):
            return result

        # If requested, also delete the user's default group (same name as user)
        if delete_default_group:
            # Check if the group exists
            group_check = await self._run_command_capture(["pw", "groupshow", username])
            if group_check.get("success"):
                group_result = await self._run_command(
                    ["pw", "groupdel", username], f"delete default group {username}"
                )
                if group_result.get("success"):
                    return {
                        "success": True,
                        "message": _USER_AND_GROUP_DELETED % username,
                    }
                # Group deletion failed but user was deleted - still return success
                self.logger.warning(
                    _USER_DELETED_GROUP_FAILED,
                    username,
                    group_result.get("error"),
                )

        return result

    async def _delete_freebsd_group(self, parameters: Dict[str, Any]) -> Dict[str, Any]:
        """Delete a group on FreeBSD using pw groupdel."""
        group_name = parameters["group_name"]
        cmd = ["pw", "groupdel", group_name]

        return await self._run_command(cmd, f"delete group {group_name}")

    # ========== OpenBSD/NetBSD User/Group Deletion ==========

    async def _delete_openbsd_netbsd_user(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Delete a user on OpenBSD/NetBSD using userdel."""
        username = parameters["username"]
        delete_default_group = parameters.get("delete_default_group", True)

        # First delete the user
        cmd = ["userdel", username]
        result = await self._run_command(cmd, f"delete user {username}")

        if not result.get("success"):
            return result

        # If requested, also delete the user's default group (same name as user)
        if delete_default_group:
            # Check if the group exists
            group_check = await self._run_command_capture(["getent", "group", username])
            if group_check.get("success"):
                group_result = await self._run_command(
                    ["groupdel", username], f"delete default group {username}"
                )
                if group_result.get("success"):
                    return {
                        "success": True,
                        "message": _USER_AND_GROUP_DELETED % username,
                    }
                # Group deletion failed but user was deleted - still return success
                self.logger.warning(
                    _USER_DELETED_GROUP_FAILED,
                    username,
                    group_result.get("error"),
                )

        return result

    async def _delete_openbsd_netbsd_group(
        self, parameters: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Delete a group on OpenBSD/NetBSD using groupdel."""
        group_name = parameters["group_name"]
        cmd = ["groupdel", group_name]

        return await self._run_command(cmd, f"delete group {group_name}")

    # ========== Helper Methods ==========

    async def _add_user_through_helper(self, username: str) -> Dict[str, Any]:
        """An agent that elevates through sudo has no ``useradd`` grant
        (28.24): its root helper builds the useradd (``pw useradd``) argv
        from the server's signed create_host_user command itself."""
        answer = await root_helper.request(
            {"op": "user_add", **root_helper.signed_fields()}
        )
        description = f"create user {username}"
        if answer.get("ok"):
            return {
                "success": True,
                "message": _("Successfully executed: %s") % description,
            }
        error_msg = str(
            answer.get("stderr") or answer.get("stdout") or ""
        ).strip() or root_helper.reason(answer)
        self.logger.error(_("Command failed (%s): %s"), description, error_msg)
        return {"success": False, "error": error_msg}

    async def _run_command(
        self, cmd: list, description: str, stdin_data: Optional[bytes] = None
    ) -> Dict[str, Any]:
        """Run an account command (as root: through ``elevate``) and return
        the result.  ``stdin_data`` (a secret) is written to its stdin."""
        if self.system_platform == "Linux":
            cmd = busybox_argv(cmd)  # Alpine: adduser/addgroup (busybox)
        cmd = elevate(cmd)
        try:
            self.logger.debug("Running command: %s (%s)", cmd[0], description)
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdin=None if stdin_data is None else asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate(stdin_data)

            if process.returncode == 0:
                return {
                    "success": True,
                    "message": _("Successfully executed: %s") % description,
                }

            error_msg = stderr.decode().strip() or stdout.decode().strip()
            self.logger.error(_("Command failed (%s): %s"), description, error_msg)
            return {"success": False, "error": error_msg}

        except FileNotFoundError as error:
            self.logger.error(_("Command not found: %s"), cmd[0])
            return {"success": False, "error": str(error)}
        except Exception as error:
            self.logger.error(_("Command execution failed: %s"), error)
            return {"success": False, "error": str(error)}

    async def _run_command_capture(self, cmd: list) -> Dict[str, Any]:
        """Run a command and capture its output."""
        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await process.communicate()

            if process.returncode == 0:
                return {
                    "success": True,
                    "output": stdout.decode().strip(),
                }

            return {
                "success": False,
                "error": stderr.decode().strip() or stdout.decode().strip(),
            }
        except Exception as error:
            return {"success": False, "error": str(error)}
