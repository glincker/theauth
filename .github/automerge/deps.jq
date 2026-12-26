# What a Dependabot commit says it changed. Commits are checked to be its own and signed first.
# A single bump often has no update-type, so it is read off the "from A to B" line.
def quote: gsub("(?<c>[.^$*+?()\\[\\]{}|\\\\])"; "\\\(.c)");
def level($a; $b):
	($a | split(".")) as $x | ($b | split(".")) as $y
	| if $x[0] != $y[0] then "major" elif $x[1] != $y[1] then "minor" else "patch" end
	| "version-update:semver-" + .;
[ .[].commit.message | . as $m
	| (split("\n---\nupdated-dependencies:\n")[1] // "" | split("\n...")[0] // "" | split("\n")) as $lines
	| reduce $lines[] as $l ([];
		if $l | startswith("- dependency-name:") then . + [{name: ($l | sub("^- dependency-name: *"; "") | gsub("[\"']"; ""))}]
		elif length > 0 and ($l | test("^  dependency-version:")) then .[-1].version = ($l | sub("^[^:]*: *"; "") | gsub("[\"']"; ""))
		elif length > 0 and ($l | test("^  update-type:")) then .[-1].type = ($l | sub("^[^:]*: *"; ""))
		else . end)
	| .[] | . as $d
	| if .type then . else
		([$m | match("(bumps?|updates) \\[?`?" + ($d.name | quote)
			+ "(`|\\]\\([^)]*\\))? from ([0-9][0-9A-Za-z.+-]*) to ([0-9][0-9A-Za-z.+-]*)"; "i")] | .[0]) as $hit
		| if $hit == null then . else
			($hit.captures[3].string | sub("\\.+$"; "")) as $to
			| if .version and .version != $to then . else .type = level($hit.captures[2].string; $to) end
		end
	end
] | unique
