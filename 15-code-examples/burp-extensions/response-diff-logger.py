#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Response Diff Logger - Burp Suite Extension (Jython)

Description:
    Burp extension that tracks response length and status code differences
    when the same endpoint is accessed with different Authorization headers.
    Useful for detecting Broken Object Level Authorization (BOLA) and
    horizontal/vertical privilege escalation vulnerabilities.

Usage:
    1. Load in Burp Suite via Extender > Add > Extension Type: Python
    2. Browse the application with different user sessions
    3. Check the extension output tab for authorization discrepancies

Related KB Article:
    webapp-kb/08-authorization/idor-bola-testing.md

Compatibility: Jython 2.7 / Burp Suite Pro/Community
"""

from burp import IBurpExtender, IHttpListener, ITab
from javax.swing import JPanel, JScrollPane, JTable, JButton
from javax.swing.table import DefaultTableModel
from java.io import PrintWriter
import re
import hashlib

# Minimum response length difference to flag as interesting
LENGTH_DIFF_THRESHOLD = 50


class BurpExtender(IBurpExtender, IHttpListener, ITab):
    """Burp extension that logs response differences across auth contexts."""

    def registerExtenderCallbacks(self, callbacks):
        """Initialize the extension and register listeners."""
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        self._stdout = PrintWriter(callbacks.getStdout(), True)

        callbacks.setExtensionName("Response Diff Logger")

        # Store: endpoint_key -> list of (auth_token_hash, status, length, body_hash)
        self._endpoint_data = {}

        # Table model for UI
        columns = [
            "Endpoint", "Method", "Auth Hash", "Status",
            "Length", "Diff from First", "Flag"
        ]
        self._table_model = DefaultTableModel(columns, 0)

        # Build UI panel
        self._panel = JPanel()
        table = JTable(self._table_model)
        scroll_pane = JScrollPane(table)
        clear_btn = JButton("Clear Results", actionPerformed=self._clear_results)
        self._panel.add(clear_btn)
        self._panel.add(scroll_pane)

        callbacks.registerHttpListener(self)
        callbacks.addSuiteTab(self)

        self._stdout.println("[*] Response Diff Logger loaded")
        self._stdout.println("[*] Length diff threshold: %d bytes" % LENGTH_DIFF_THRESHOLD)

    def getTabCaption(self):
        """Return the tab name for the Burp UI."""
        return "AuthDiff"

    def getUiComponent(self):
        """Return the UI panel component."""
        return self._panel

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        """Intercept responses and compare against previous requests to same endpoint."""
        if messageIsRequest:
            return

        # Only process in-scope traffic
        http_service = messageInfo.getHttpService()
        if not self._callbacks.isInScope(
            self._helpers.buildUrl(
                http_service.getProtocol(),
                http_service.getHost(),
                http_service.getPort(),
                "/"
            )
        ):
            return

        request_info = self._helpers.analyzeRequest(messageInfo)
        response_info = self._helpers.analyzeResponse(messageInfo.getResponse())

        # Build endpoint key: METHOD + path (without query string)
        url = request_info.getUrl()
        method = request_info.getMethod()
        path = url.getPath()
        endpoint_key = "%s %s%s" % (method, http_service.getHost(), path)

        # Extract auth token hash for identification
        auth_hash = self._extract_auth_hash(request_info.getHeaders())

        # Get response details
        status_code = response_info.getStatusCode()
        response_body = messageInfo.getResponse()[response_info.getBodyOffset():]
        response_length = len(response_body)
        body_hash = hashlib.md5(str(response_body)).hexdigest()[:8]

        # Record entry
        entry = {
            "auth_hash": auth_hash,
            "status": status_code,
            "length": response_length,
            "body_hash": body_hash,
        }

        if endpoint_key not in self._endpoint_data:
            self._endpoint_data[endpoint_key] = []

        records = self._endpoint_data[endpoint_key]
        records.append(entry)

        # Compare with first recorded response for this endpoint
        flag = ""
        diff = 0
        if len(records) > 1:
            first = records[0]
            diff = response_length - first["length"]

            if first["status"] != status_code:
                flag = "STATUS_DIFF"
            elif abs(diff) > LENGTH_DIFF_THRESHOLD:
                flag = "LENGTH_DIFF"
            elif first["body_hash"] != body_hash and abs(diff) < LENGTH_DIFF_THRESHOLD:
                flag = "CONTENT_DIFF"

        # Add row to table
        self._table_model.addRow([
            endpoint_key, method, auth_hash,
            str(status_code), str(response_length),
            "%+d" % diff if diff != 0 else "baseline",
            flag if flag else "-"
        ])

        if flag:
            self._stdout.println("[!] %s detected: %s (status=%d, len=%d, diff=%+d)" % (
                flag, endpoint_key, status_code, response_length, diff
            ))

    def _extract_auth_hash(self, headers):
        """Extract and hash the authorization token from request headers.

        Args:
            headers: List of HTTP header strings

        Returns:
            Short hash string identifying the auth context
        """
        for header in headers:
            lower = header.lower()
            if lower.startswith("authorization:") or lower.startswith("cookie:"):
                value = header.split(":", 1)[1].strip()
                return hashlib.md5(value).hexdigest()[:8]
        return "no-auth"

    def _clear_results(self, event):
        """Clear all stored results and table rows."""
        self._endpoint_data = {}
        self._table_model.setRowCount(0)
        self._stdout.println("[*] Results cleared")
