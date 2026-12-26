# Translations

The English [README](../../README.md) is the source. Each `README.<code>.md` here is a short version of it:
title, one paragraph, install, the short quickstart, a five line feature list, the logo tables and links.

## Add a language

1. Copy an existing file to `README.<code>.md`, using a BCP 47 code such as `fr` or `ko`.
2. Translate the prose. Leave code blocks, commands, package names and numbers as they are in English.
3. Add the language to the switcher line in the English README and in every file here.
4. Run `sh scripts/check-i18n.sh` from the repository root.

## Keeping them in step

`scripts/check-i18n.sh` fails when a code block in a translation no longer appears in the English README,
when a translation is missing from the English switcher, or when a numeric claim such as "40" is not in the
English file. Run it after changing the Install or Quickstart sections.

Feature lists are not machine checked. When a feature changes stability (for example experimental to stable),
update the five files in the same pull request.
