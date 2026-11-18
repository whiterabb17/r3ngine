"""Named OSINT dork categories (replaces hard-coded if/elif in dorks.py).

Each entry expands into one or more DorkQuery objects for a target host.
Priority: lower number = higher priority (secrets/config before social).
"""
from __future__ import annotations

from typing import Any

# priority bands: secrets/config 10-20, admin 30, docs 40, social/noise 70+
NAMED_CATEGORIES: dict[str, dict[str, Any]] = {
    "login_pages": {
        "priority": 30,
        "page_count": 5,
        "mode": "keywords",
        "site": "_target_",
        "keywords": ["/login/", "login.html"],
    },
    "admin_panels": {
        "priority": 30,
        "page_count": 5,
        "mode": "keywords",
        "site": "_target_",
        "keywords": ["/admin/", "admin.html"],
    },
    "dashboard_pages": {
        "priority": 30,
        "page_count": 5,
        "mode": "keywords",
        "site": "_target_",
        "keywords": ["/dashboard/", "dashboard.html"],
    },
    "stackoverflow": {
        "priority": 70,
        "page_count": 2,
        "mode": "keywords",
        "site": "stackoverflow.com",
        "keywords": ["_host_"],
    },
    "social_media": {
        "priority": 80,
        "page_count": 2,
        "mode": "multi_site_keywords",
        "sites": [
            "tiktok.com",
            "facebook.com",
            "twitter.com",
            "youtube.com",
            "reddit.com",
        ],
        "keywords": ["_host_"],
    },
    "project_management": {
        "priority": 60,
        "page_count": 2,
        "mode": "multi_site_keywords",
        "sites": ["trello.com", "atlassian.net"],
        "keywords": ["_host_"],
    },
    "code_sharing": {
        "priority": 40,
        "page_count": 2,
        "mode": "multi_site_keywords",
        "sites": ["github.com", "gitlab.com", "bitbucket.org"],
        "keywords": ["_host_"],
    },
    "config_files": {
        "priority": 10,
        "page_count": 4,
        "mode": "extensions",
        "site": "_target_",
        "extensions": [
            "env",
            "xml",
            "conf",
            "toml",
            "yml",
            "yaml",
            "cnf",
            "inf",
            "rdp",
            "ora",
            "txt",
            "cfg",
            "ini",
        ],
    },
    "jenkins": {
        "priority": 35,
        "page_count": 1,
        "mode": "keywords",
        "site": "_target_",
        "keywords": ["Jenkins"],
    },
    "wordpress_files": {
        "priority": 35,
        "page_count": 5,
        "mode": "keywords",
        "site": "_target_",
        "keywords": ["/wp-content/", "/wp-includes/"],
    },
    "php_error": {
        "priority": 25,
        "page_count": 5,
        "mode": "keywords",
        "site": "_target_",
        "keywords": ["PHP Parse error", "PHP Warning", "PHP Error"],
    },
    "exposed_documents": {
        "priority": 40,
        "page_count": 7,
        "mode": "extensions",
        "site": "_target_",
        "extensions": [
            "doc",
            "docx",
            "odt",
            "pdf",
            "rtf",
            "sxw",
            "psw",
            "ppt",
            "pptx",
            "pps",
            "csv",
        ],
    },
    "db_files": {
        "priority": 10,
        "page_count": 1,
        "mode": "extensions",
        "site": "_target_",
        "extensions": ["sql", "db", "dbf", "mdb"],
    },
    "git_exposed": {
        "priority": 10,
        "page_count": 1,
        "mode": "extensions",
        "site": "_target_",
        "extensions": ["git"],
    },
}

HIGH_VALUE_CATEGORIES = frozenset(
    {
        "config_files",
        "db_files",
        "git_exposed",
        "credentials_secrets",
        "php_error",
        "custom_dork",
        "custom_dork_yaml",
        "custom_dork_ui",
    }
)
