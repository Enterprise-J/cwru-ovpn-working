import Foundation

package enum Redaction {
    package static let maximumDetailBytes = 1024

    private static let controlSequences: NSRegularExpression = {
        let ignored = #"[\x00-\x08\x0b-\x1a\x1c-\x1f\x7f-\x9a\x9c-\x9f]*+"#
        let csi = #"(?:\x1b"# + ignored + #"\[|\x9b)"# + ignored
            + "(?:[0-?]" + ignored + ")*+(?:[ -/]" + ignored + ")*+[@-~]"
        return try! NSRegularExpression(pattern: "(?:" + csi + #"|[\x00-\x08\x0b-\x1f\x7f-\x9f])++"#)
    }()
    private static let schemeOrURI = try! NSRegularExpression(pattern: #"\b[A-Za-z][A-Za-z0-9.+-]*+(?:://([^\s<>"]*[^'\s<>"]|))?"#)

    private static let rules: [(NSRegularExpression, String)] = {
        let key = #"(?:[a-z0-9]+[-_])*(?:(?:access|auth|id|refresh)[-_]?token|session[-_]?id|samlresponse|assertion|token|password|passwd|pass|otp|secret)"#
        let value = #"(?s)"(?:\\.|[^"\\])*+(?:"|\\?\z)|'(?:\\.|[^'\\])*+(?:'|\\?\z)|[^\s&,"']+"#
        let patterns = [
            (#"(?is)-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----.*?(?:-----END \1-----|\z)"#, "[redacted]"),
            (#"(?i)\bsession token:[^\n]*"#, "Session token: [redacted]"),
            (#"(?i)\b(CRV1|CR_TEXT|OPEN_URL|WEB_AUTH):[^\n]*"#, "$1:[redacted]"),
            (#"(?i)\b((?:proxy-)?authorization|set-cookie|cookie)\s*:[^\n]*"#, "$1: [redacted]"),
            (#"(?i)\[auth-token\]\s+\S+"#, "[auth-token] [redacted]"),
            (#"(?i)\bbearer\s+\S+"#, "Bearer [redacted]"),
            (#"(?i)(?<![\w-])(["']?"# + key + #"["']?\s*[:=]\s*)(?:"# + value + ")", "$1[redacted]")
        ]
        return patterns.map { (try! NSRegularExpression(pattern: $0.0), $0.1) }
    }()

    private static func scrubURIs(_ text: String) -> String {
        let source = text as NSString
        var result = "", copied = 0
        schemeOrURI.enumerateMatches(in: text, range: NSRange(location: 0, length: source.length)) { match, _, _ in
            let range = match!.range(at: 1)
            guard range.location != NSNotFound else { return }
            let bytes = source.substring(with: range).utf8
            let path = bytes.prefix { $0 != UInt8(ascii: "?") && $0 != UInt8(ascii: "#") }
            let userInfo = path.prefix { $0 != UInt8(ascii: "/") }.lastIndex(of: UInt8(ascii: "@"))
            guard userInfo != nil || path.endIndex < bytes.endIndex else { return }
            result += source.substring(with: NSRange(location: copied, length: range.location - copied))
            if let userInfo {
                result += "[redacted]" + String(decoding: path[userInfo...], as: UTF8.self)
            } else {
                result += String(decoding: path, as: UTF8.self)
            }
            let suffix = bytes[path.endIndex...]
            if suffix.first == UInt8(ascii: "?") { result += "?[redacted]" }
            if suffix.contains(UInt8(ascii: "#")) { result += "#[redacted]" }
            copied = NSMaxRange(range)
        }
        return copied == 0 ? text : result + source.substring(from: copied)
    }

    private static func applyRules(_ text: String) -> String {
        rules.reduce(scrubURIs(text)) { current, rule in
            rule.0.stringByReplacingMatches(in: current, range: NSRange(current.startIndex..., in: current), withTemplate: rule.1)
        }
    }

    package static func redact(_ text: String) -> String {
        let source = text as NSString
        var pieces: [String] = []
        var start = 0
        controlSequences.enumerateMatches(in: text, range: NSRange(location: 0, length: source.length)) { match, _, stop in
            let range = match!.range
            if start < range.location {
                pieces.append(source.substring(with: NSRange(location: start, length: range.location - start)))
            }
            start = NSMaxRange(range)
            if pieces.count == 16 && start < source.length {
                pieces[15] += "[redacted]"
                start = source.length
                stop.pointee = true
            }
        }
        if start < source.length { pieces.append(source.substring(from: start)) }
        return pieces.reversed().reduce("") { result, piece in applyRules(piece + result) }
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
