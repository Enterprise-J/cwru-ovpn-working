import Foundation

package enum Redaction {
    package static let maximumDetailBytes = 1024

    private static let rules: [(NSRegularExpression, String)] = {
        let uri = #"(?i)(\b[a-z][\w+.\-]*://)"#
        let path = #"([^\s<>"'?#]*)"#
        let key = #"(?:[a-z\d]+[-_])*(?:(?:access|auth|id|refresh)[-_]?token|session[-_]?id|samlresponse|assertion|token|password|passwd|pass|otp|secret)"#
        let value = #""(?:\\.|[^"\\])*(?:"|\z)|'(?:\\.|[^'\\])*(?:'|\z)|[^\s&,"']+"#
        let patterns = [
            (#"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"#, ""),
            (#"[\x00-\x08\x0b-\x1f\x7f-\x9f]"#, ""),
            (uri + #"[^\s/?#<>"']*@"#, "$1[redacted]@"),
            (uri + path + #"(\?[^#\s<>"']*)?#[^\s<>"']*"#, "$1$2$3#[redacted]"),
            (uri + path + #"\?[^#\s<>"']*"#, "$1$2?[redacted]"),
            (#"(?is)-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----.*?(?:-----END \1-----|\z)"#, "[redacted]"),
            (#"(?i)\bsession token:[^\n]*"#, "Session token: [redacted]"),
            (#"(?i)\b(CRV1|CR_TEXT|OPEN_URL|WEB_AUTH):[^\n]*"#, "$1:[redacted]"),
            (#"(?i)\b((?:proxy-)?authorization|set-cookie|cookie)[ \t]*:[^\n]*"#, "$1: [redacted]"),
            (#"(?i)\[auth-token\]\s+\S+"#, "[auth-token] [redacted]"),
            (#"(?i)\bbearer\s+\S+"#, "Bearer [redacted]"),
            (#"(?is)(?<![\w-])(["']?"# + key + #"["']?\s*[:=]\s*)(?:"# + value + ")", "$1[redacted]")
        ]
        return patterns.map { (try! NSRegularExpression(pattern: $0.0), $0.1) }
    }()

    package static func redact(_ text: String) -> String {
        rules.reduce(text) { current, rule in
            rule.0.stringByReplacingMatches(in: current, range: NSRange(current.startIndex..., in: current), withTemplate: rule.1)
        }
    }

    package static func detail(_ text: String) -> String {
        var result = "", bytes = 0
        for scalar in redact(text).unicodeScalars {
            let printable: Unicode.Scalar = scalar.properties.generalCategory == .control ? " " : scalar
            bytes += UTF8.width(printable)
            if bytes > maximumDetailBytes { break }
            result.unicodeScalars.append(printable)
        }
        return result
    }

    package static func alertText(_ text: String) -> String {
        String(String.UnicodeScalarView(redact(text).unicodeScalars.map {
            ["\n", "\t", "\u{2028}", "\u{2029}"].contains($0) ? " " : $0
        }))
    }
}
