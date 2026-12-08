package io.github.begdebekir.burp.common;

import burp.api.montoya.core.Marker;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/** Builders for Burp scanner issues, with evidence highlighting. */
public final class Issues {
    private Issues() {}

    public static AuditIssue issue(String name, String detailHtml, String remediationHtml, String backgroundHtml,
                                   HttpRequestResponse base, AuditIssueSeverity severity,
                                   AuditIssueConfidence confidence, HttpRequestResponse... evidence) {
        List<HttpRequestResponse> ev = new ArrayList<>();
        for (HttpRequestResponse rr : evidence) if (rr != null) ev.add(rr);
        return AuditIssue.auditIssue(
                name,
                detailHtml,
                remediationHtml,
                base.request().url(),
                severity,
                confidence,
                backgroundHtml,
                remediationHtml,
                severity,
                ev);
    }

    /** Issue without an HTTP base message (e.g. a DNS-only finding); evidence may be empty. */
    public static AuditIssue issue(String name, String detailHtml, String remediationHtml, String backgroundHtml,
                                   String baseUrl, AuditIssueSeverity severity,
                                   AuditIssueConfidence confidence, HttpRequestResponse... evidence) {
        List<HttpRequestResponse> ev = new ArrayList<>();
        for (HttpRequestResponse rr : evidence) if (rr != null) ev.add(rr);
        return AuditIssue.auditIssue(name, detailHtml, remediationHtml, baseUrl, severity, confidence,
                backgroundHtml, remediationHtml, severity, ev);
    }

    /** Keep one issue per (name, url, detail); new detail text = separate issue. */
    public static ConsolidationAction consolidate(AuditIssue existing, AuditIssue newIssue) {
        if (Objects.equals(existing.name(), newIssue.name())
                && Objects.equals(existing.baseUrl(), newIssue.baseUrl())
                && Objects.equals(existing.detail(), newIssue.detail())) {
            return ConsolidationAction.KEEP_EXISTING;
        }
        return ConsolidationAction.KEEP_BOTH;
    }

    /** Highlight every occurrence of the given strings in the response. */
    public static HttpRequestResponse markResponse(HttpRequestResponse rr, String... needles) {
        if (rr == null || rr.response() == null) return rr;
        String body = rr.response().toString();
        List<Marker> markers = new ArrayList<>();
        for (String n : needles) {
            for (int idx : Text.indexesOf(body, n, 20)) markers.add(Marker.marker(idx, idx + n.length()));
        }
        return markers.isEmpty() ? rr : rr.withResponseMarkers(markers);
    }

    /** Highlight every occurrence of the given strings in the request. */
    public static HttpRequestResponse markRequest(HttpRequestResponse rr, String... needles) {
        if (rr == null || rr.request() == null) return rr;
        String req = rr.request().toString();
        List<Marker> markers = new ArrayList<>();
        for (String n : needles) {
            for (int idx : Text.indexesOf(req, n, 20)) markers.add(Marker.marker(idx, idx + n.length()));
        }
        return markers.isEmpty() ? rr : rr.withRequestMarkers(markers);
    }

    public static HttpRequestResponse mark(HttpRequestResponse rr, String requestNeedle, String... responseNeedles) {
        HttpRequestResponse out = requestNeedle == null ? rr : markRequest(rr, requestNeedle);
        return responseNeedles.length == 0 ? out : markResponse(out, responseNeedles);
    }

    public static String ul(List<String> items) {
        StringBuilder sb = new StringBuilder("<ul>");
        for (String s : items) sb.append("<li>").append(s).append("</li>");
        return sb.append("</ul>").toString();
    }

    public static String ul(String... items) {
        return ul(Arrays.asList(items));
    }

    public static String code(String s) {
        return "<code>" + Text.html(s) + "</code>";
    }
}
