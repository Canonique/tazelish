# SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
# SPDX-License-Identifier: MIT

# Oh My Zsh plugin: completion for `tazelish` and the `+<version>` argument of `tazel`.
if (( $+commands[tazelish] )); then
    source <(tazelish shell-completion zsh)
fi
