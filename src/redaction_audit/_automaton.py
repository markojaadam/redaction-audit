"""A small Aho-Corasick automaton."""

from collections import deque
from collections.abc import Sequence


class Automaton:
    """Find which of a set of non-empty, distinct patterns occur in texts."""

    def __init__(self, patterns: Sequence[str]) -> None:
        self._goto: list[dict[str, int]] = [{}]
        self._pattern: list[int] = [-1]
        for index, pattern in enumerate(patterns):
            node = 0
            for char in pattern:
                child = self._goto[node].get(char)
                if child is None:
                    child = len(self._goto)
                    self._goto[node][char] = child
                    self._goto.append({})
                    self._pattern.append(-1)
                node = child
            self._pattern[node] = index
        self._fail = [0] * len(self._goto)
        # Nearest node on the failure chain that ends a pattern; 0 (the root) means none.
        self._link = [0] * len(self._goto)
        queue = deque(self._goto[0].values())
        while queue:
            node = queue.popleft()
            for char, child in self._goto[node].items():
                fail = self._step(self._fail[node], char)
                self._fail[child] = fail
                self._link[child] = fail if self._pattern[fail] >= 0 else self._link[fail]
                queue.append(child)

    def _step(self, node: int, char: str) -> int:
        while node and char not in self._goto[node]:
            node = self._fail[node]
        return self._goto[node].get(char, 0)

    def search(self, text: str, found: set[int]) -> None:
        """Add the indices of all patterns occurring in ``text`` to ``found``.

        ``found`` must only have been filled by this method: a pattern already present implies
        that all its pattern suffixes are present too, so its chain is not walked again.
        """
        node = 0
        for char in text:
            node = self._step(node, char)
            match = node if self._pattern[node] >= 0 else self._link[node]
            while match and self._pattern[match] not in found:
                found.add(self._pattern[match])
                match = self._link[match]
