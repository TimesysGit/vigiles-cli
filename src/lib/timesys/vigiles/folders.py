# SPDX-FileCopyrightText: 2023 Timesys Corporation
# SPDX-License-Identifier: MIT

import timesys
from typing import List


def get_folders(group_token=None, folder_token=None, archived_only=False):
    """Get all folders that are owned by the current user.

    If a group token is configured on the llapi object, only folders belonging
    to that group will be returned.

    If a folder token is configured on the llapi object, only folders belonging
    to that folder will be returned.

    By default, only active folders are returned. If the `archived_only` parameter is set to True,
    only archived folders will be returned

    Returns
    -------
    list of dict
        List of folder information dictionaries with keys:
            "folder_token", "folder_name", "folder_description", "creation_date", "group_token"
    """

    data = {}
    group_token = group_token or timesys.llapi.group_token
    folder_token = folder_token or timesys.llapi.folder_token

    if group_token and not folder_token:
        data["group_token"] = group_token
    if folder_token:
        data["folder_token"] = folder_token
    if archived_only:
        data["archived_only"] = archived_only

    resource = "/api/v1/vigiles/folders"
    return timesys.llapi.GET(resource, data_dict=data)


def create_folder(folder_name, description=None, group_token=None, folder_token=None, inherit_compliance_settings=None):
    """Create a new folder with given group/folder token

    Parameters
    ----------
    folder_name : str
        Name for the new folder
    description : str, optional
        Description for the new folder
    group_token : str, optional
        Group token under which to create the folder
    folder_token : str, optional
        Folder token under which to create the folder
    inherit_compliance_settings : bool, optional
        Whether the new folder inherits its parent's compliance settings

    Returns
    -------
    dict
        Dictionary of new folder information with keys:
            "folder_name", "group_token", "folder_token", "description", "creation_date"
    """

    data = {
        "folder_name": folder_name,
    }
    group_token = group_token or timesys.llapi.group_token
    folder_token = folder_token or timesys.llapi.folder_token

    if description:
        data["description"] = description
    if group_token and not folder_token:
        data["group_token"] = group_token
    if folder_token:
        data["folder_token"] = folder_token
    if inherit_compliance_settings is not None:
        data["inherit_compliance_settings"] = inherit_compliance_settings

    return timesys.llapi.POST("/api/v1/vigiles/folders", data_dict=data)


def archive_folders(tokens: List[str]):
    """
    Archive multiple folders

    Parameters
    ----------
    tokens : List[str]
        List of folder token to archive

    Returns
    -------
    dict
        A JSON response indicating success or failure of the request.
    """

    data = {"tokens": tokens}
    resource = "/api/v1/vigiles/folders/archive"
    return timesys.llapi.PATCH(resource, data_dict=data)


def unarchive_folders(tokens: List[str]):
    """
    Unarchive multiple folders

    Parameters
    ----------
    tokens : List[str]
        List of folder token to unarchive

    Returns
    -------
    dict
        A JSON response indicating success or failure of the request.
    """

    data = {"tokens": tokens}
    resource = "/api/v1/vigiles/folders/unarchive"
    return timesys.llapi.PATCH(resource, data_dict=data)
