# Phishing Analyzer: Automated Email Triage Pipeline

## Overview
The Phishing Analyzer is a Python-based security tool designed to automate the initial triage of suspicious email (.eml) files. It extracts key indicators of compromise (IOCs), evaluates header integrity, and enriches data using external threat intelligence.

## Technical Capabilities
- **Header Analysis:** Evaluates SMTP headers for spoofing risks, including Reply-To and Return-Path mismatches.
- **Artifact Extraction:** Extracts Sender IPs and URLs using EmlParser and custom Regular Expressions.
- **Threat Intelligence:** Integrates with VirusTotal v3 API for real-time reputation scoring and domain categorization.
- **Safety Protocols:** Automatically defangs all extracted URLs (e.g., hXXps[://]) to prevent accidental execution during review.

## Technical Deep Dive: The Extraction Logic

Standard email parsers often fail when phishing emails use **Quoted-Printable encoding** or complex HTML structures to hide malicious links. To solve this, this tool utilizes a dual-layer extraction approach:
1.  **Library Parsing:** Leverages `eml-parser` for structured data (SMTP headers and obvious body URIs).
2.  **Regex Fallback:** Implements a secondary "Deep Scan" using Regular Expressions on the raw byte stream. This captures obfuscated URLs and cleans common encoding artifacts (e.g., converting `=3D` back to `=`) that automated filters might overlook.

### IP Infrastructure Analysis
The tool doesn't just pull any IP; it iterates through the `Received` headers to identify the originating hop. It includes logic to ignore RFC1918 private address spaces (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), ensuring that API credits are only used on external, actionable infrastructure.