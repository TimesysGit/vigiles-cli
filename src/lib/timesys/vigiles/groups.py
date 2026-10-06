# SPDX-FileCopyrightText: 2023 Timesys Corporation
# SPDX-License-Identifier: MIT

import timesys

from typing import List, Optional

def get_groups(include_private_workspaces=False):
    """Get group info for all active groups available to the current user

    Parameters
    ----------
    include_private_workspaces: bool, optional
        True to include other user's private workspaces. This flag is for
        admins and org admins. If true, user's private workspaces will be indicated
        via their email.

    Returns
    -------
    list of dict containing
        name : str
            Group name
        description : str
            Group description
        token : str
            Group token
        group_type : str
            Group type (Group or Subgroup)
        organization_token : str
            Parent organization token
    """

    resource = "/api/v1/vigiles/groups"
    data = {"include_private_workspaces": include_private_workspaces}

    return timesys.llapi.GET(resource, data_dict=data)


def get_archived_groups():
    """Get group info for all archived groups available to the current user

    Returns
    -------
    list of dict containing
        name : str
            Group name
        description : str
            Group description
        token : str
            Group token
        group_type : str
            Group type (Group or Subgroup)
        organization_token : str
            Parent organization token
    """

    resource = "/api/v1/vigiles/groups/archived"
    return timesys.llapi.GET(resource)


def create_group(group_name, group_description=None, group_token=None, inherit_compliance_settings=None):
    """Create a new group for the current user

    Parameters
    ----------
    group_name : str
        Name for the new group
    group_description : str, optional
        Description for the new group
    group_token : str, optional
        If group to be created is a subgroup, provide group token of parent
        group
    inherit_compliance_settings : bool, optional
        Whether the new group inherits its parent's compliance settings

    Returns
    -------
    dict
        name : str
            Name of group
        description : str
            Description of group
        token : str
            Token of the new group
    """

    if not group_name:
        raise Exception("group_name is required")

    resource = "/api/v1/vigiles/groups"
    data = {"group_name": group_name}

    if group_description:
        data["description"] = group_description

    if group_token is None:
        group_token = timesys.llapi.group_token

    if group_token:
        data["group_token"] = group_token

    if inherit_compliance_settings is not None:
        data["inherit_compliance_settings"] = inherit_compliance_settings

    return timesys.llapi.POST(resource, data_dict=data)


def get_group_info(group_token=None, subgroups=False):
    """Get group information from a group_token

    If a token is passed, it will be used.
    If no token is passed, but a group_token is configured on the llapi object, it will be used.
    If neither are provided, an Exception will be raised.

    Parameters
    ----------
    group_token : str, optional
        Token of the group to retrieve info for
    subgroups: bool, optional
        Set this to True to include subgroup details, default is False

    Returns
    -------
    dict
        name : str
            Group name
        description : str
            Group description
        token : str
            Group token
        group_type : str
            Group type (Group or Subgroup)
        organization_token : str
            Parent organization token
        subgroups : dict
            Subgroup dict containing subgroup name and token
    """

    if group_token is None:
        group_token = timesys.llapi.group_token

    if not group_token:
        raise Exception('group_token is required either as a parameter or configured on the llapi object')

    resource = f"/api/v1/vigiles/groups/{group_token}"
    data = {"subgroups": subgroups}

    return timesys.llapi.GET(resource, data_dict=data)


def bulk_archive_groups(tokens: List[str]):
    """Archive multiple groups

    Parameters
    ----------
    tokens : List[str]
        List of group token to archive
    """

    data = {"tokens": tokens}

    resource = "/api/v1/vigiles/groups/archive"
    return timesys.llapi.PATCH(resource, data_dict=data)


def bulk_unarchive_groups(tokens: List[str]):
    """Unarchive multiple groups

    Parameters
    ----------
    tokens : List[str]
        List of group token to unarchive
    """

    data = {"tokens": tokens}

    resource = "/api/v1/vigiles/groups/unarchive"
    return timesys.llapi.PATCH(resource, data_dict=data)


def delete_group(group_token):
    """Deletes a given group/subgroup

    Parameters
    ----------
    group_token : str
        Token of the group to be deleted

    Raises
    ------
    Exception
        If no group_token is provided

    Returns
    -------
    dict
        message: str
            Success message on successful deletion
        status_code: int
            Status code
    """
    if not group_token:
        raise Exception('group_token is required')

    resource = f"/api/v1/vigiles/groups/{group_token}"

    return timesys.llapi.DELETE(resource)


def get_group_members(group_token):
    """Gets a list of group members

    Parameters
    ----------
    group_token : str
        Token of the group whose members are to be retrieved

    Raises
    ------
    Exception
        If no group_token is provided

    Returns
    -------
    dict
        group_name : str
            Name of the group
        description : str
            Description of the group
        token : str
            Group token
        group_type : str
            Type of the group
        group_members : list of dict
            An array of objects, representing a group member's details
    """
    if not group_token:
        raise Exception('group_token is required')

    resource = f"/api/v1/vigiles/groups/{group_token}/members"

    return timesys.llapi.GET(resource)


def add_group_member(group_token, member_email, role, access_subgroups=False):
    """Adds a new member to the specified group.

    Parameters
    ----------
    group_token : str
        Token of the group to which the member is to be added
    member_email : str
        Email address of the member to be added
    role : str
        Role to assign to the new member
    access_subgroups : bool, optional
        If True, user will be allowed access to all the subgroups of the specified group

    Raises
    ------
    Exception
        If any of the required parameters (`group_token`, `member_email`, or `role`) is not provided

    Returns
    -------
    dict
        message: str
            Success message on successfuly adding the user
        status_code: int
            Status code
    """
    if not group_token:
        raise Exception('group_token is required')
    if not member_email:
        raise Exception('member_email is required')
    if not role:
        raise Exception('role is required')

    resource = f"/api/v1/vigiles/groups/{group_token}/members"
    payload = {
        "member_email": member_email,
        "role": role,
        "allow_access_to_subgroups": access_subgroups
    }

    return timesys.llapi.POST(resource, data_dict=payload, json=True)


def update_group_member(group_token, member_email, new_role):
    """Update the group member

    Parameters
    ----------
    group_token : str
        Token of the group to which the member is to be updated
    member_email : str
        Email address of the member to be updated
    new_role : str
        New role to assign to the member

    Returns
    -------
    dict
        message: str
            Success message on successfuly adding the user
        status_code: int
            Status code

    Raises
    ------
    Exception
        If any of the required parameters (`group_token`, `member_email`, or `role`) is not provided.
    """
    if not group_token:
        raise Exception('group_token is required')
    if not member_email:
        raise Exception('member_email is required')
    if not new_role:
        raise Exception('new_role is required')

    resource = f"/api/v1/vigiles/groups/{group_token}/members/{member_email}"
    payload = {
        "new_role": new_role
    }

    return timesys.llapi.PUT(resource, data_dict=payload, json=True)

def remove_group_member(group_token, member_email):
    """Remove a user from the specified group

    Parameters
    ----------
    group_token : str
        Token of the group from which the user is to be removed
    member_email : str
        Email Address of the user to be removed from the group

    Returns
    -------
    dict
        message: str
            Success message on successfuly adding the user
        status_code: int
            Status code

    Raises
    ------
    Exception
        If any of the required parameters (`group_token`, `member_email`) is not provided.
    """
    if not group_token:
        raise Exception('group_token is required')
    if not member_email:
        raise Exception('member_email is required')

    resource = f"/api/v1/vigiles/groups/{group_token}/members/{member_email}"

    return timesys.llapi.DELETE(resource)


def get_group_settings(group_token=None):
    """Get group settings for a group

    If a token is passed, it will be used.
    If no token is passed, but a group_token is configured on the llapi object, it will be used.
    If neither are provided, an Exception will be raised.

    Parameters
    ----------
    group_token : str, optional
        Token of the group to retrieve group settings info for

    Returns
    -------
    dict
        name : str
            Group name
        token : str
            Group token
        "vuln_identifiers": List
            List of identifiers used to match the vulnerabilities
        "vuln_strict_match": str
            "on" if strict vulnerability based on name and vendor is enabled else "off"
        report_dep_vulns: str
            "on" if report_dep_vulns is enabled else "off"
        auto_close_jira_issues: str
            "on" if auto_close_jira_issues is enabled else "off"
        generate_vuln_attr_on_date: str
            "on" if generate_vuln_attr_on_date is enable else "off"
    """

    if group_token is None:
        group_token = timesys.llapi.group_token

    if not group_token:
        raise Exception('group_token is required either as a parameter or configured on the llapi object')

    resource = f"/api/v1/vigiles/groups/{group_token}/settings"

    return timesys.llapi.GET(resource)


def update_group_settings(
        group_token=None,
        vuln_identifiers=None,
        vuln_strict_match=None,
        report_dep_vulns=None,
        auto_close_jira_issues=None,
        generate_vuln_attr_on_date=None,
    ):
    """Update group settings for a group

    If a token is passed, it will be used.
    If no token is passed, but a group_token is configured on the llapi object, it will be used.
    If neither are provided, an Exception will be raised.

    Parameters
    ----------
    group_token : str, optional
        Token of the group to retrieve group settings info for
    vuln_identifiers: List, Optional
        List of identifiers used to match the vulnerabilities
    vuln_strict_match: str, Optional
        "on" if strict vulnerability based on name and vendor is enabled else "off"
    report_dep_vulns: str, Optional
        Enable/Disable vulnerability reporting for package dependencies
    auto_close_jira_issues: str, Optional
        Automatically close Jira issues when the associated vulnerability no longer appears in the latest report
        Accepted options: ["on", "off"]
    generate_vuln_attr_on_date: str, Optional
        Enable detection of the first occurrence of a vulnerability in the SBOM chain during report scan, which may affect the scan duration
        Accepted options: ["on", "off"]

    Returns
    -------
    dict
        message: str
            Success message on successfuly updating the group settings
        status_code: int
            Status code
    """

    if group_token is None:
        group_token = timesys.llapi.group_token

    if not group_token:
        raise Exception('group_token is required either as a parameter or configured on the llapi object')

    resource = f"/api/v1/vigiles/groups/{group_token}/settings"

    payload = {}

    if vuln_identifiers is not None:
        payload["vuln_identifiers"] = vuln_identifiers
    if vuln_strict_match is not None:
        payload["vuln_strict_match"] = vuln_strict_match
    if report_dep_vulns is not None:
        payload["report_dep_vulns"] = report_dep_vulns
    if auto_close_jira_issues is not None:
        payload["auto_close_jira_issues"] = auto_close_jira_issues
    if generate_vuln_attr_on_date is not None:
        payload["generate_vuln_attr_on_date"] = generate_vuln_attr_on_date

    return timesys.llapi.PATCH(resource, data_dict=payload)


def search_activity_log(group_token=None, folder_token=None, manifest_token=None, report_token=None, user_email=None, package_name=None, package_version=None, vuln_id=None, log_type=None, log_method=None):
    """ Search the activity log

    Parameters
    ----------
    group_token : str
        Token of the group to search
    folder_token: str, optional
        Token of the folder to filter by
    manifest_token: str, optional
        Token of the SBOM to filter by
    report_token: str, optional
        Token of the report to filter by
    user_email: str, optional
        Email of the user to filter by
    log_type: str, optional
        Type of log to filter by. Acceptable values are:
            "create_note", "delete_note", "import_note", "update_vuln_status", "import_vuln_status", "update_custom_score", "import_custom_score", "create_jira_issue", "delete_jira_issue"
    log_method: str, optional
        Method of log to filter by. Acceptable values are:
            "api", "ui"
    package_name: str, optional
        Package name to filter by
    package_version: str, optional
        Package version to filter by
    vuln_id: str, optional
        Vulnerability ID to filter by

    Returns
    -------
    results : ``array(object)``
        Array of activity log objects with keys:
        "date", "log_type", "method", "description", "group", "folder", "report", "manifest", "user", "vuln_id", "package", "package_version"
    """
    group_token = group_token or timesys.llapi.group_token
    folder_token = folder_token or timesys.llapi.folder_token

    if not group_token:
        raise Exception('group_token is required either as a parameter or configured on the llapi object')

    resource = f"/api/v1/vigiles/groups/{group_token}/activity_log"

    data = {
        "group_token": group_token
    }

    if log_type:
        data["log_type"] = log_type
    if log_method:
        data["log_method"] = log_method

    if folder_token:
        data["folder_token"] = folder_token
    if manifest_token:
        data["manifest_token"] = manifest_token
    if report_token:
        data["report_token"] = report_token
    if user_email:
        data["user_email"] = user_email

    if package_name:
        data["package_name"] = package_name
    if package_version:
        data["package_version"] = package_version
    if vuln_id:
        data["vuln_id"] = vuln_id

    return timesys.llapi.GET(resource, data_dict=data)
