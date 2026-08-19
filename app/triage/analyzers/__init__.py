"""The analyzers themselves.

One module per family. Universal analyzers run on every sample; format-specific
ones arrive in later versions and declare which file types they apply to.

No analyzer executes a sample, loads it as a library, or hands it to an
installed system tool. They read bytes.
"""

from __future__ import annotations
