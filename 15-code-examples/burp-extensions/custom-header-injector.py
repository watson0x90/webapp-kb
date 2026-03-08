#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Custom Header Injector - Burp Suite Extension (Jython)

Description:
    Burp extension that adds custom headers to every in-scope request.
    Supports X-Forwarded-For IP rotation, custom authentication headers,
    and configurable header sets. Uses the IHttpListener interface to
    intercept and modify requests before they leave Burp.

Usage:
    1. Load in Burp Suite via Extender > Add > Extension Type: Python
    2. Configure headers in the CUSTOM_HEADERS dict below
    3. All in-scope requests will have headers injected automatically

Related KB Article:
    webapp-kb/05-tools/burp-suite-extensions.md

Compatibility: Jython 2.7 / Burp Suite Pro/Community
"""

from burp import IBurpExtender, IHttpListener
from java.io import PrintWriter
import random
import re

# --- Configuration ---
CUSTOM_HEADERS = {
    "X-Custom-Auth": "Bearer test-token-change-me",
    "X-Requested-With": "XMLHttpRequest",
}

# IP ranges for X-Forwarded-For rotation (private ranges for testing)
XFF_POOL = [
    "127.0.0.1",
    "10.0.0.{0}",
    "172.16.0.{0}",
    "192.168.1.{0}",
]

ROTATE_XFF = True
ADD_CUSTOM_HEADERS = True


class BurpExtender(IBurpExtender, IHttpListener):
    """Main Burp extension class implementing IBurpExtender and IHttpListener."""

    def registerExtenderCallbacks(self, callbacks):
        """Called by Burp when the extension is loaded."""
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        self._stdout = PrintWriter(callbacks.getStdout(), True)
        self._stderr = PrintWriter(callbacks.getStderr(), True)

        callbacks.setExtensionName("Custom Header Injector")
        callbacks.registerHttpListener(self)

        self._stdout.println("[*] Custom Header Injector loaded successfully")
        self._stdout.println("[*] XFF Rotation: %s" % ("ON" if ROTATE_XFF else "OFF"))
        self._stdout.println("[*] Custom Headers: %d configured" % len(CUSTOM_HEADERS))

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        """Process each HTTP message passing through Burp.

        Args:
            toolFlag: Burp tool that generated the message
            messageIsRequest: True if this is a request, False for response
            messageInfo: IHttpRequestResponse object
        """
        if not messageIsRequest:
            return

        # Only modify in-scope requests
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
        headers = list(request_info.getHeaders())
        body = messageInfo.getRequest()[request_info.getBodyOffset():]

        # Add X-Forwarded-For with rotation
        if ROTATE_XFF:
            headers = self._remove_header(headers, "X-Forwarded-For")
            xff_ip = self._generate_xff_ip()
            headers.append("X-Forwarded-For: %s" % xff_ip)

        # Add custom headers
        if ADD_CUSTOM_HEADERS:
            for header_name, header_value in CUSTOM_HEADERS.items():
                headers = self._remove_header(headers, header_name)
                headers.append("%s: %s" % (header_name, header_value))

        # Rebuild the request with modified headers
        new_request = self._helpers.buildHttpMessage(headers, body)
        messageInfo.setRequest(new_request)

        self._stdout.println("[+] Headers injected for: %s%s" % (
            http_service.getHost(), request_info.getUrl().getPath()
        ))

    def _remove_header(self, headers, header_name):
        """Remove an existing header by name (case-insensitive).

        Args:
            headers: List of header strings
            header_name: Name of header to remove

        Returns:
            Filtered list of headers
        """
        pattern = re.compile(r"^%s\s*:" % re.escape(header_name), re.IGNORECASE)
        return [h for h in headers if not pattern.match(h)]

    def _generate_xff_ip(self):
        """Generate a random IP from the XFF pool.

        Returns:
            String IP address
        """
        template = random.choice(XFF_POOL)
        if "{0}" in template:
            return template.format(random.randint(1, 254))
        return template
