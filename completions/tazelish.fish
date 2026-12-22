# SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
# SPDX-License-Identifier: MIT

# Fisher plugin: completion for `tazelish` and the `+<version>` argument of `tazel`.
if type -q tazelish
    tazelish shell-completion fish | source
end
