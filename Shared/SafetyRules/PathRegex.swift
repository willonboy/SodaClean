//
//  PathRegex.swift
//  SodaClean
//
//  Created by zt on 2026/12/21.
//

import Foundation

/// A small, linear-time regular expression engine for relative sandbox paths.
///
/// Supported syntax:
/// - literals and `/`
/// - `.` (any character except `/`)
/// - `*`, `+`, `?`
/// - `[abc]`, `[a-z]`, `[^0-9]`
/// - `(...)`, `|`
/// - `^` and `$` (accepted, but matching is always full-path)
/// - escapes for metacharacters
///
/// Unsupported syntax: backreferences, lookarounds, named groups, possessive
/// quantifiers, repetition braces and character-class shorthands such as `\d`.
/// Matching uses memoized NFA-style evaluation, so a pattern cannot trigger
/// catastrophic backtracking.
struct PathRegex {
    private let root: Node
    let literalPrefix: String

    init(pattern: String) throws {
        guard !pattern.isEmpty, pattern.count <= 512 else {
            throw PathRegexError.invalidPattern("pattern length must be 1...512")
        }
        var parser = Parser(pattern)
        self.root = try parser.parse()
        self.literalPrefix = parser.literalPrefix
    }

    func matches(_ text: String) -> Bool {
        guard text.count <= 1024 else { return false }
        let input = Array(text)
        var memo: [MemoKey: Set<Int>] = [:]
        let ends = match(root, input: input, index: 0, memo: &memo)
        return ends.contains(input.count)
    }

    /// Returns true when some string starting with `prefix` matches the pattern
    /// while extending at least one character beyond the prefix.
    func canMatchPrefix(_ prefix: String) -> Bool {
        guard prefix.count <= 1024 else { return false }
        let input = Array(prefix)
        var memo: [PrefixMemoKey: Set<MatchPosition>] = [:]
        let ends = matchPrefix(root, input: input, position: .index(0), memo: &memo)
        return ends.contains(.beyond)
    }

    private struct MemoKey: Hashable {
        let node: Int
        let index: Int
    }

    private enum MatchPosition: Hashable {
        case index(Int)
        case beyond
    }

    private struct PrefixMemoKey: Hashable {
        let node: Int
        let position: MatchPosition
    }

    private final class Node {
        enum Kind {
            case empty
            case literal(Character)
            case any
            case characterClass(CharacterClass)
            case concat([Node])
            case alternate([Node])
            case star(Node)
        }

        let id: Int
        let kind: Kind

        init(id: Int, kind: Kind) {
            self.id = id
            self.kind = kind
        }
    }

    private struct CharacterClass {
        let negated: Bool
        let singles: Set<Character>
        let ranges: [ClosedRange<Character>]

        func matches(_ character: Character) -> Bool {
            let hit = singles.contains(character) || ranges.contains { $0.contains(character) }
            return negated ? !hit : hit
        }
    }

    private func match(_ node: Node,
                       input: [Character],
                       index: Int,
                       memo: inout [MemoKey: Set<Int>]) -> Set<Int> {
        let key = MemoKey(node: node.id, index: index)
        if let cached = memo[key] { return cached }

        let result: Set<Int>
        switch node.kind {
        case .empty:
            result = [index]

        case .literal(let character):
            if index < input.count, input[index] == character {
                result = [index + 1]
            } else {
                result = []
            }

        case .any:
            if index < input.count, input[index] != "/" {
                result = [index + 1]
            } else {
                result = []
            }

        case .characterClass(let characterClass):
            if index < input.count, characterClass.matches(input[index]) {
                result = [index + 1]
            } else {
                result = []
            }

        case .concat(let nodes):
            var positions: Set<Int> = [index]
            for child in nodes {
                var next: Set<Int> = []
                for position in positions {
                    next.formUnion(match(child, input: input, index: position, memo: &memo))
                }
                positions = next
                if positions.isEmpty { break }
            }
            result = positions

        case .alternate(let nodes):
            var positions: Set<Int> = []
            for child in nodes {
                positions.formUnion(match(child, input: input, index: index, memo: &memo))
            }
            result = positions

        case .star(let child):
            var positions: Set<Int> = [index]
            var queue: [Int] = [index]
            var visited: Set<Int> = [index]
            while let position = queue.popLast() {
                let next = match(child, input: input, index: position, memo: &memo)
                for candidate in next where visited.insert(candidate).inserted {
                    positions.insert(candidate)
                    queue.append(candidate)
                }
            }
            result = positions
        }

        memo[key] = result
        return result
    }

    private func matchPrefix(_ node: Node,
                             input: [Character],
                             position: MatchPosition,
                             memo: inout [PrefixMemoKey: Set<MatchPosition>]) -> Set<MatchPosition> {
        let key = PrefixMemoKey(node: node.id, position: position)
        if let cached = memo[key] { return cached }

        let result: Set<MatchPosition>
        switch node.kind {
        case .empty:
            result = [position]

        case .literal(let character):
            switch position {
            case .beyond:
                result = [.beyond]
            case .index(let index):
                if index < input.count {
                    result = input[index] == character ? [.index(index + 1)] : []
                } else {
                    result = [.beyond]
                }
            }

        case .any:
            switch position {
            case .beyond:
                result = [.beyond]
            case .index(let index):
                if index < input.count {
                    result = input[index] != "/" ? [.index(index + 1)] : []
                } else {
                    result = [.beyond]
                }
            }

        case .characterClass(let characterClass):
            switch position {
            case .beyond:
                result = [.beyond]
            case .index(let index):
                if index < input.count {
                    result = characterClass.matches(input[index]) ? [.index(index + 1)] : []
                } else {
                    // Every parsed class contains at least one matchable character.
                    result = [.beyond]
                }
            }

        case .concat(let nodes):
            var positions: Set<MatchPosition> = [position]
            for child in nodes {
                var next: Set<MatchPosition> = []
                for current in positions {
                    next.formUnion(matchPrefix(child, input: input, position: current, memo: &memo))
                }
                positions = next
                if positions.isEmpty { break }
            }
            result = positions

        case .alternate(let nodes):
            var positions: Set<MatchPosition> = []
            for child in nodes {
                positions.formUnion(matchPrefix(child, input: input, position: position, memo: &memo))
            }
            result = positions

        case .star(let child):
            var positions: Set<MatchPosition> = [position]
            var queue: [MatchPosition] = [position]
            while let current = queue.popLast() {
                let next = matchPrefix(child, input: input, position: current, memo: &memo)
                for candidate in next where positions.insert(candidate).inserted {
                    queue.append(candidate)
                }
            }
            result = positions
        }

        memo[key] = result
        return result
    }

    // MARK: - Parser

    private struct Parser {
        private let characters: [Character]
        private var index: Int = 0
        private var nextNodeID: Int = 0
        private(set) var literalPrefix: String = ""
        private var literalPrefixOpen: Bool = true

        init(_ pattern: String) {
            self.characters = Array(pattern)
        }

        mutating func parse() throws -> Node {
            let node = try parseAlternation()
            guard index == characters.count else {
                throw PathRegexError.invalidPattern("unexpected '\(characters[index])' at offset \(index)")
            }
            return node
        }

        private mutating func parseAlternation() throws -> Node {
            let basePrefix = literalPrefix
            let basePrefixOpen = literalPrefixOpen
            var nodes = [try parseConcatenation()]
            var prefixes = [literalPrefix]
            while peek() == "|" {
                index += 1
                literalPrefix = basePrefix
                literalPrefixOpen = basePrefixOpen
                nodes.append(try parseConcatenation())
                prefixes.append(literalPrefix)
            }
            if nodes.count == 1 { return nodes[0] }
            literalPrefix = commonLiteralPrefix(prefixes)
            literalPrefixOpen = false
            return makeNode(.alternate(nodes))
        }

        private func commonLiteralPrefix(_ values: [String]) -> String {
            guard !values.isEmpty else { return "" }
            let characters = values.map(Array.init)
            let limit = characters.map(\.count).min() ?? 0
            var result = ""
            for index in 0..<limit {
                let character = characters[0][index]
                guard characters.allSatisfy({ $0[index] == character }) else { break }
                result.append(character)
            }
            return result
        }

        private mutating func parseConcatenation() throws -> Node {
            var nodes: [Node] = []
            while let character = peek(), character != ")", character != "|" {
                nodes.append(try parseRepeat())
            }
            if nodes.isEmpty { return makeNode(.empty) }
            if nodes.count == 1 { return nodes[0] }
            return makeNode(.concat(nodes))
        }

        private mutating func parseRepeat() throws -> Node {
            var node = try parseAtom()
            var quantifierApplied = false
            while let character = peek(), character == "*" || character == "+" || character == "?" {
                if quantifierApplied {
                    throw PathRegexError.invalidPattern("multiple quantifiers are not supported")
                }
                index += 1
                quantifierApplied = true
                literalPrefixOpen = false
                switch character {
                case "*":
                    node = makeNode(.star(node))
                case "+":
                    node = makeNode(.concat([node, makeNode(.star(node))]))
                case "?":
                    node = makeNode(.alternate([makeNode(.empty), node]))
                default:
                    break
                }
            }
            return node
        }

        private mutating func parseAtom() throws -> Node {
            guard let character = peek() else {
                throw PathRegexError.invalidPattern("unexpected end of pattern")
            }

            switch character {
            case "(":
                index += 1
                literalPrefixOpen = false
                if peek() == "?" {
                    throw PathRegexError.invalidPattern("lookaround and named groups are not supported")
                }
                let node = try parseAlternation()
                guard peek() == ")" else {
                    throw PathRegexError.invalidPattern("missing closing ')'")
                }
                index += 1
                return node

            case "[":
                literalPrefixOpen = false
                return makeNode(.characterClass(try parseCharacterClass()))

            case ".":
                index += 1
                literalPrefixOpen = false
                return makeNode(.any)

            case "^", "$":
                // Matching is always full-path, so anchors are redundant.
                index += 1
                return makeNode(.empty)

            case "\\":
                index += 1
                guard index < characters.count else {
                    throw PathRegexError.invalidPattern("trailing escape")
                }
                let escaped = characters[index]
                if escaped.isNumber || escaped == "d" || escaped == "w" || escaped == "s" || escaped == "b" {
                    throw PathRegexError.invalidPattern("character-class shorthands and backreferences are not supported")
                }
                index += 1
                if literalPrefixOpen { literalPrefix.append(escaped) }
                return makeNode(.literal(escaped))

            case "*", "+", "?":
                throw PathRegexError.invalidPattern("quantifier without preceding atom")

            case "{", "}":
                throw PathRegexError.invalidPattern("repetition braces are not supported")

            case "]", "|":
                throw PathRegexError.invalidPattern("unexpected '\(character)'")

            default:
                index += 1
                if literalPrefixOpen { literalPrefix.append(character) }
                return makeNode(.literal(character))
            }
        }

        private mutating func parseCharacterClass() throws -> CharacterClass {
            guard peek() == "[" else {
                throw PathRegexError.invalidPattern("expected '['")
            }
            index += 1
            var negated = false
            if peek() == "^" {
                negated = true
                index += 1
            }

            var singles: Set<Character> = []
            var ranges: [ClosedRange<Character>] = []
            var first = true

            while let character = peek(), character != "]" || first {
                first = false
                if character == "]" {
                    // A literal ']' at the start of the class.
                    singles.insert(character)
                    index += 1
                    continue
                }

                let start = try parseClassCharacter()
                if peek() == "-", index + 1 < characters.count, characters[index + 1] != "]" {
                    index += 1
                    let end = try parseClassCharacter()
                    guard start <= end else {
                        throw PathRegexError.invalidPattern("invalid character range")
                    }
                    ranges.append(start...end)
                } else {
                    singles.insert(start)
                }
            }

            guard peek() == "]" else {
                throw PathRegexError.invalidPattern("missing closing ']'")
            }
            index += 1
            guard !singles.isEmpty || !ranges.isEmpty else {
                throw PathRegexError.invalidPattern("empty character class")
            }
            return CharacterClass(negated: negated, singles: singles, ranges: ranges)
        }

        private mutating func parseClassCharacter() throws -> Character {
            guard let character = peek() else {
                throw PathRegexError.invalidPattern("unterminated character class")
            }
            if character == "\\" {
                index += 1
                guard index < characters.count else {
                    throw PathRegexError.invalidPattern("trailing escape in character class")
                }
                let escaped = characters[index]
                index += 1
                return escaped
            }
            index += 1
            return character
        }

        private func peek() -> Character? {
            index < characters.count ? characters[index] : nil
        }

        private mutating func makeNode(_ kind: Node.Kind) -> Node {
            defer { nextNodeID += 1 }
            return Node(id: nextNodeID, kind: kind)
        }
    }
}

enum PathRegexError: Error, CustomStringConvertible {
    case invalidPattern(String)

    var description: String {
        switch self {
        case .invalidPattern(let message): return message
        }
    }
}
