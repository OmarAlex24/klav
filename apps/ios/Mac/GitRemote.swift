import Foundation

/// «Choose local repo…» in «Link a repository» (ADR 0032 §2): the URL of a
/// folder's `origin` remote, read from its Git config in Swift, without
/// running `git`. `klav-core` normalizes whatever this finds
/// (`normalize_repo_url`), so only the URL is needed here.
enum GitRemote {
    /// What a chosen folder says.
    enum Found: Equatable {
        /// Its `origin` remote, with any password or token taken out of
        /// an `https://` URL so it never shows on screen.
        case url(String)
        /// No `.git` directory or file in the folder itself.
        case noRepository
        /// A Git repository without an `origin` remote with a URL.
        case noOrigin

        /// What the sheet says under the field about `folder`.
        func note(folder: String) -> String {
            switch self {
            case .url: return String(localized: "From the origin remote of “\(folder)”.")
            case .noRepository: return String(localized: "“\(folder)” isn’t a Git repository. Choose the folder that holds its .git.")
            case .noOrigin: return String(localized: "“\(folder)” has no origin remote. Type the repository’s URL instead.")
            }
        }
    }

    /// The `origin` remote of the repository whose top folder is `folder`.
    /// Handles a plain `.git` directory and the `.git` file of a worktree
    /// or a submodule (`gitdir: …`); a worktree's remotes live in the main
    /// repository's config, which `commondir` points to.
    static func origin(ofFolder folder: URL) -> Found {
        guard let config = configFile(ofFolder: folder) else { return .noRepository }
        guard let text = try? String(contentsOf: config, encoding: .utf8) else { return .noRepository }
        guard let url = originURL(inConfig: text) else { return .noOrigin }
        return .url(withoutPassword(url))
    }

    /// Where the config with the remotes is, or nil when `folder` isn't
    /// the top of a Git repository.
    static func configFile(ofFolder folder: URL) -> URL? {
        let dotGit = folder.appendingPathComponent(".git")
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: dotGit.path, isDirectory: &isDirectory) else { return nil }
        let ownDir: URL
        if isDirectory.boolValue {
            ownDir = dotGit
        } else {
            guard let text = try? String(contentsOf: dotGit, encoding: .utf8),
                  let pointed = gitDir(fromDotGitFile: text, relativeTo: folder) else { return nil }
            ownDir = pointed
        }
        // A worktree's own directory names the main one in `commondir`.
        let commonDir = (try? String(contentsOf: ownDir.appendingPathComponent("commondir"), encoding: .utf8))
            .map { resolve($0.trimmingCharacters(in: .whitespacesAndNewlines), against: ownDir) } ?? ownDir
        let config = commonDir.appendingPathComponent("config")
        return FileManager.default.fileExists(atPath: config.path) ? config : nil
    }

    /// The directory a `.git` file points to: `gitdir: <path>`, relative
    /// to the folder that holds the file unless it is absolute.
    static func gitDir(fromDotGitFile text: String, relativeTo folder: URL) -> URL? {
        for line in text.split(whereSeparator: \.isNewline) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.lowercased().hasPrefix("gitdir:") else { continue }
            let path = trimmed.dropFirst("gitdir:".count).trimmingCharacters(in: .whitespaces)
            return path.isEmpty ? nil : resolve(path, against: folder)
        }
        return nil
    }

    /// The first `url` of `[remote "origin"]` in a Git config: section
    /// names and keys in any case, the old `[remote.origin]` form, quoted
    /// values and comments after `#` or `;`.
    static func originURL(inConfig text: String) -> String? {
        var inOrigin = false
        for raw in text.split(whereSeparator: \.isNewline) {
            var line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("[") {
                guard let close = line.firstIndex(of: "]") else { inOrigin = false; continue }
                inOrigin = isOriginSection(String(line[line.index(after: line.startIndex)..<close]))
                // A key may follow the header on the same line.
                line = line[line.index(after: close)...].trimmingCharacters(in: .whitespaces)
            }
            guard inOrigin, !line.isEmpty, !line.hasPrefix("#"), !line.hasPrefix(";"),
                  let equals = line.firstIndex(of: "=") else { continue }
            let key = line[..<equals].trimmingCharacters(in: .whitespaces).lowercased()
            guard key == "url" else { continue }
            let value = unquote(String(line[line.index(after: equals)...]))
            if !value.isEmpty { return value }
        }
        return nil
    }

    /// `remote "origin"` (the subsection keeps its case) or `remote.origin`.
    private static func isOriginSection(_ header: String) -> Bool {
        let header = header.trimmingCharacters(in: .whitespaces)
        if let quote = header.firstIndex(of: "\"") {
            let name = header[..<quote].trimmingCharacters(in: .whitespaces).lowercased()
            let rest = header[header.index(after: quote)...]
            guard let end = rest.lastIndex(of: "\"") else { return false }
            return name == "remote" && rest[..<end] == "origin"
        }
        return header.lowercased() == "remote.origin"
    }

    /// A value as Git reads it: trimmed, a comment cut where it starts
    /// outside quotes, the quotes dropped and `\"` and `\\` unescaped.
    private static func unquote(_ raw: String) -> String {
        var out = ""
        var quoted = false
        var escaped = false
        for char in raw.trimmingCharacters(in: .whitespaces) {
            if escaped {
                out.append(char == "t" ? "\t" : char == "n" ? "\n" : char)
                escaped = false
            } else if char == "\\" {
                escaped = true
            } else if char == "\"" {
                quoted.toggle()
            } else if !quoted, char == "#" || char == ";" {
                break
            } else {
                out.append(char)
            }
        }
        return out.trimmingCharacters(in: .whitespaces)
    }

    /// An `https://user:token@host/…` URL without its user part: the
    /// repository is the same, and a token never reaches the field.
    /// SSH URLs keep their user (`git@`), which is no secret.
    static func withoutPassword(_ url: String) -> String {
        guard let scheme = url.range(of: "://") else { return url }
        let rest = url[scheme.upperBound...]
        let authorityEnd = rest.firstIndex(of: "/") ?? rest.endIndex
        guard let at = rest[..<authorityEnd].lastIndex(of: "@") else { return url }
        let user = rest[..<at]
        let web = url.lowercased().hasPrefix("http://") || url.lowercased().hasPrefix("https://")
        guard web || user.contains(":") else { return url }
        return String(url[..<scheme.upperBound]) + rest[rest.index(after: at)...]
    }

    /// The repository's own name, to suggest as its project's:
    /// `https://github.com/acme/horizon.git`, `git@github.com:acme/horizon.git`
    /// and `github.com/acme/horizon/` all give `horizon`. Nil unless it has
    /// a host and an `owner/repo` path, as `normalize_repo_url` asks.
    static func repoName(from raw: String) -> String? {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty, !text.contains(where: { $0.isWhitespace }) else { return nil }
        let host: Substring
        let path: Substring
        if let scheme = text.range(of: "://") {
            let rest = text[scheme.upperBound...]
            let slash = rest.firstIndex(of: "/") ?? rest.endIndex
            host = rest[..<slash]
            path = rest[slash...]
        } else if let colon = text.firstIndex(of: ":"), !text[..<colon].contains("/") {
            // SCP-style SSH: `git@github.com:owner/repo.git`.
            host = text[..<colon]
            path = text[text.index(after: colon)...]
        } else {
            guard let slash = text.firstIndex(of: "/") else { return nil }
            host = text[..<slash]
            path = text[slash...]
        }
        guard !host.isEmpty else { return nil }
        var segments = path.prefix { $0 != "?" && $0 != "#" }
            .split(separator: "/").map(String.init)
        if let last = segments.last, last.lowercased().hasSuffix(".git") {
            segments[segments.count - 1] = String(last.dropLast(4))
        }
        segments.removeAll { $0.isEmpty }
        guard segments.count >= 2, !segments.contains(where: { $0 == "." || $0 == ".." }) else { return nil }
        return segments.last
    }

    private static func resolve(_ path: String, against base: URL) -> URL {
        let expanded = (path as NSString).expandingTildeInPath
        let url = expanded.hasPrefix("/") ? URL(fileURLWithPath: expanded)
                                          : base.appendingPathComponent(expanded)
        return url.standardizedFileURL
    }
}
