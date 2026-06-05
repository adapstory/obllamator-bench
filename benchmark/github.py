from __future__ import annotations

import base64
import json
import os
import re
import urllib.parse
import urllib.request
from typing import Any

from .logging_utils import get_logger
from .models import GitHubSource


class GitHubError(RuntimeError):
    pass


def parse_github_url(url: str) -> GitHubSource:
    logger = get_logger()
    logger.debug("Parsing GitHub URL: %s", url.strip())
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.netloc not in {"github.com", "www.github.com"}:
        raise GitHubError("Поддерживаются только ссылки на github.com")

    parts = [part for part in parsed.path.split("/") if part]
    if len(parts) < 2:
        raise GitHubError("Не удалось распознать owner/repo из GitHub URL")

    owner, repo = parts[0], parts[1]
    ref = "main"
    subpath = ""

    if len(parts) >= 4 and parts[2] in {"tree", "blob"}:
        ref = parts[3]
        if len(parts) > 4:
            subpath = "/".join(parts[4:])

    return GitHubSource(
        url=url.strip(),
        owner=owner,
        repo=repo,
        ref=ref,
        subpath=subpath,
    )


class GitHubClient:
    def __init__(self, token: str | None = None) -> None:
        self.token = token or os.getenv("GITHUB_TOKEN")
        self.logger = get_logger()
        self._tree_cache: dict[tuple[str, str], list[str]] = {}
        self._json_cache: dict[str, dict[str, Any]] = {}
        self._file_cache: dict[tuple[str, str, str], bytes] = {}

    def _request_json(self, url: str) -> dict[str, Any]:
        if url in self._json_cache:
            return self._json_cache[url]
        self.logger.debug("Requesting GitHub API: %s", url)
        request = urllib.request.Request(url, headers=self._headers())
        try:
            with urllib.request.urlopen(request) as response:
                payload = json.loads(response.read().decode("utf-8"))
                self._json_cache[url] = payload
                return payload
        except Exception as exc:  # pragma: no cover - network dependent
            raise GitHubError(f"Ошибка запроса к GitHub API: {exc}") from exc

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "obllamator-benchmark-cli",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def get_repo_tree(self, source: GitHubSource) -> list[str]:
        cache_key = (source.slug, source.ref)
        if cache_key in self._tree_cache:
            return self._tree_cache[cache_key]
        self.logger.debug("Loading repository tree for %s@%s", source.slug, source.ref)
        ref = urllib.parse.quote(source.ref, safe="")
        url = (
            f"https://api.github.com/repos/{source.owner}/{source.repo}/git/trees/"
            f"{ref}?recursive=1"
        )
        payload = self._request_json(url)
        tree = payload.get("tree", [])
        paths = [node["path"] for node in tree if node.get("type") == "blob"]
        self._tree_cache[cache_key] = paths
        self.logger.debug("Repository tree loaded: %d files", len(paths))
        return paths

    def get_file_bytes(self, source: GitHubSource, path: str) -> bytes:
        cache_key = (source.slug, source.ref, path)
        if cache_key in self._file_cache:
            return self._file_cache[cache_key]
        self.logger.debug("Loading file from GitHub: %s", path)
        quoted_path = "/".join(urllib.parse.quote(p, safe="") for p in path.split("/"))
        ref = urllib.parse.quote(source.ref, safe="")
        url = (
            f"https://api.github.com/repos/{source.owner}/{source.repo}/contents/"
            f"{quoted_path}?ref={ref}"
        )
        payload = self._request_json(url)
        if payload.get("type") != "file":
            raise GitHubError(f"Ожидался файл по пути {path}")

        content = payload.get("content", "")
        encoding = payload.get("encoding")
        if encoding == "base64":
            data = base64.b64decode(content)
            self._file_cache[cache_key] = data
            return data
        data = content.encode("utf-8")
        self._file_cache[cache_key] = data
        return data

    def get_file_text(self, source: GitHubSource, path: str) -> str:
        return self.get_file_bytes(source, path).decode("utf-8")

    def get_repo_archive_bytes(self, source: GitHubSource) -> bytes:
        self.logger.debug(
            "Downloading repository archive for %s@%s", source.slug, source.ref
        )
        ref = urllib.parse.quote(source.ref, safe="")
        url = f"https://codeload.github.com/{source.owner}/{source.repo}/tar.gz/{ref}"
        request = urllib.request.Request(url, headers=self._headers())
        try:
            with urllib.request.urlopen(request) as response:
                return response.read()
        except Exception as exc:  # pragma: no cover - network dependent
            raise GitHubError(f"Ошибка загрузки archive из GitHub: {exc}") from exc

    def resolve_commit_sha(self, source: GitHubSource) -> str:
        if source.commit_sha:
            return source.commit_sha
        ref = urllib.parse.quote(source.ref, safe="")
        url = f"https://api.github.com/repos/{source.owner}/{source.repo}/commits/{ref}"
        payload = self._request_json(url)
        sha = payload.get("sha")
        if not sha:
            raise GitHubError(
                f"Не удалось разрешить commit SHA для {source.slug}@{source.ref}"
            )
        source.commit_sha = sha
        self.logger.debug("Resolved commit SHA: %s", sha)
        return sha

    def find_paths(self, source: GitHubSource, pattern: str) -> list[str]:
        regex = re.compile(pattern)
        return [path for path in self.get_repo_tree(source) if regex.search(path)]
