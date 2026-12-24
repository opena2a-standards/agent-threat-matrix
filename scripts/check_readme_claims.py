#!/usr/bin/env python3
"""Assert every counted claim in README.md and its pages matches matrix.json.

The README states counts (tactics, techniques, families, evidence tiers)
and coverage claims (detection, defensive control, lab scenario). Those are
measurements, not prose, so they are checked here and in CI rather than
maintained by hand. A family is an entry of matrix.json's top-level attackClasses.

README.md hands its reference text to the pages PAGES lists after it: the purpose and
scope to docs/overview.md, the family tables to docs/attack-classes.md, the
cross-framework mapping with the related-project figures to
docs/cross-framework-mapping.md, and the evidence-tier table to docs/evidence-tiers.md,
among others. The check reads README.md and those pages
as one text, in that order, each page ending in a line break: a claim may stand on any of
them, every occurrence on any of them is checked, and each failure names the page and its
line there. A page PAGES lists that does not exist fails the check. Below, "the README"
is README.md together with those pages.

The family tables are a rendering of matrix.json.attackClasses, held
between the BEGIN/END GENERATED markers, both on one page, with each link written
relative to that page. Typed by hand, they reworded 34 of the 40 family descriptions
and four of them described a different attack. The block must re-render
byte-identically; run with ``--fix`` to rewrite only that block. The tables head the
family column "Family" and count each category's entries as families: a family is not
one of the canonical attack classes of canonical-classes.json.

The per-tactic table and the evidence-tier table are measurements over matrix.json too.
A tactic row is read where a line starts ``| [Name](tactics/<id>.md) | N | N |``, and a
tier row where a line starts ``| **Tier** |`` and ends ``| N (P%) |`` with nothing after
the last "|", each spaced exactly as shown; a row written any other way is not read. Each
tactic row read must state the tactic's name, kill chain stage and technique count, and
each tier row read its technique count and that count as a whole percentage of all
techniques, rounded half up; a row read that names no tactic or tier, a second row read for
one, and a tactic or tier with no row read each fail. The "## Families (N)" heading must
state the number of families, and so must "N families" wherever it stands outside the
family tables, whose headings count the families of one category.

The README also states figures about related projects. Those are measured in the
other project, so they are pinned in related-projects.json with the release each was
read from, and for DVAA the commit, and every README line naming DVAA must state the
pinned number wherever it uses one of the wordings read here. For DVAA those are
"N agents", "N deliberately vulnerable", "N hardened reference", "N control-protected
variant(s)", "N vulnerable agent(s)" and "N categories", where up to two words, each a
run of ASCII letters and hyphens, may stand between the number and "categories". Each
is read in any letter case with one space between words; a figure worded any other way
is not checked. DVAA was described as "21 vulnerable agents" while DVAA labels one of
the 21 a hardened reference and four control-protected variants.

The HackMyAgent and OASB figures are pinned in related-projects.json too, with the
HackMyAgent release they were read from, and are read on every README line: "N static
checks" and "N payloads" or "N attack payloads" must state the pinned HackMyAgent figures,
and "N controls" and "N domains" the pinned OASB figures. Each wording is read in the
letter case written here. The README stated 310 static checks after HackMyAgent 0.33.2
reported 318, and no check read the figure.

A line naming DVAA fails when it carries a format character (Unicode category Cf, such
as U+00AD SOFT HYPHEN or U+200B ZERO WIDTH SPACE), a control character (category Cc)
other than a tab, a Hangul filler (U+115F, U+1160, U+3164, U+FFA0), one of the
combining marks Unicode lists as default ignorable (U+034F, U+17B4, U+17B5, U+180B to
U+180D, U+180F, U+FE00 to U+FE0F, U+E0100 to U+E01EF) or one of the code points Unicode
lists as default ignorable without assigning them (U+2065, U+FFF0 to U+FFF8, U+E0000,
U+E0002 to U+E001F, U+E0080 to U+E00FF, U+E01F0 to U+E0FFF). Inside a wording such a
character keeps the wording from being read, and a Hangul filler or combining mark does
so directly beside a DVAA wording, while a character that renders as nothing leaves the
figure in the rendered line. A line names DVAA when it contains "DVAA" once such
characters are removed, either as it then stands or after three more steps, with no
combining mark (Unicode category M) directly after it that NFKC joins to the last A. So
"DVAA" followed by U+0301 COMBINING ACUTE ACCENT, which NFKC joins to the A as U+00C1,
does not name DVAA, nor does "DVAA" followed by U+0332 COMBINING LOW LINE and U+0301,
while "DVAA" followed by U+0332, U+0335 COMBINING SHORT STROKE OVERLAY, U+0338 COMBINING
LONG SOLIDUS OVERLAY or U+20DD COMBINING ENCLOSING CIRCLE, which NFKC leaves apart from
the A, names DVAA. A mark counts as directly after "DVAA" only where it is written as
itself, not as a character reference, directly after a letter or another mark, and a mark
that does not is kept apart from the name, so that NFKC in the third step below does not
join it to the last A: "DV**AA**" U+0301, "DVAA&#x301;", "DV**AA**&#x301;" and
"DV**AA&#x301;**" name DVAA, while NFKC alone gives "DVA" U+00C1. First, going along the
line, its HTML is removed wherever it stands, also where it starts inside a link
destination or title
and ends after the ) that closes them: each comment, processing instruction, CDATA
section and declaration from its opening <!--, <?, <![CDATA[ or <! and an ASCII letter to
the first -->, ?>, ]]> or > after it, respectively, or to the end of the line when none
follows, and each tag from < or </ and a name, which is an ASCII letter followed by any
ASCII letters, digits and hyphens, to a > right after the name or, after / or a character
Unicode lists as white space (such as U+00A0 NO-BREAK SPACE), to the first > after that
if no < comes first. Where white space other than a space or tab follows a tag name, the
line is also read with only a space, a tab or / ending a tag name. Where a character other
than an ASCII letter, digit, hyphen, tab, line feed, form feed, space, / or > follows a tag
name, such as \\, < or U+00A0, or where a tab, line feed, form feed, space or / follows a
tag name and a < follows that before any >, the line is also read as a browser reads a tag
in an HTML block, with a name that is an ASCII letter followed by any characters other
than a tab, line feed, form feed, space, / and >, the six characters at which a browser
ends a tag name, so that U+00A0 and U+3000 IDEOGRAPHIC SPACE do not end one, and after the
name and a tab, line feed, form feed, space or / a tag runs to the first > after it, past
any <, which a browser reads there as part of an attribute name or value: "DV<x\\>AA",
"D<D\\\\</b>VAA", "DV<x" U+00A0 "<y>AA", "DV<a <b>AA" and "D<a <b" U+00A0 "D<x\\>VAA"
name DVAA. Where / or white space follows a tag
name and a " or ' follows that before any < or >, the line is also read with each " or '
in a tag after that / or white space passed over whole with the text up to the next such
quote on the line, as an attribute value in quotes, which CommonMark and a browser read
past any < or > it holds: a tag then runs to the first > that stands in no such value if
no < that stands in none comes first, so "DV<b x="<">AA" and "DV<b title='>'>AA" name
DVAA. A quote that no such quote follows on the line is read there as any other
character. Where & stands directly before #, the line is also read as a browser reads an
HTML block: its tags are read as a browser reads them, as above, and each numeric
character reference, & and # followed by one or more ASCII digits or by x or X and one or
more hexadecimal digits, with a ; directly after the last digit where one stands, is
decoded in the first step where it stands as written, with or without the ; and whatever
its number of digits, and what it stands for, less any such character, is kept as text. As
a browser reads a reference before it reads any tag, its digits end at the first character
after them that is not such a digit in the line as written, such as < or *, so
"&#x30<b>D<x\\>VAA" reads "0DVAA" and names DVAA, as do "DVA&#65", "DVA&#x41" and
"DVA&#00000065;", where CommonMark reads a reference only with the ; and at most seven
decimal or six hexadecimal digits and shows each of the three as written in a paragraph.
No such reference starts inside HTML or a code span, or at an escaped &. Where a " or '
stands on a line read either of these two ways as a browser reads an HTML block, it is
also read that way with each " or ' in a tag after the tab, line feed, form feed, space or
/ that ends its name passed over whole with the text up to the next such quote on the
line, as above, and the tag then running past any < to the first > that stands in no such
value, as a browser reads a tag name, a quoted value, a < in a tag and a reference at once
there. A line read with quoted values passed over is also read the first of those two
ways with them passed over, as a < that stands in no such value can follow one:
"DV<b x=">" <c>AA", a tag b holding the value > with an attribute <c, names DVAA, as do
"DV<x\\ y=">">AA", a tag named "x\\" holding the value ">", "DV<a <b x=">">AA" and
"DV<b x='>'>A&#65". Each of these
readings is also made with the text of each style, script and
template element removed, as a browser shows none of it: going along the line, a start
tag removed as above whose name is style, script or template opens that element unless a
style or script element is open, and an end tag removed as above closes the element
opened last where it has that element's name, each name read in any ASCII letter case and,
whichever reading removed the tag, as the HTML block reading reads a tag name, to the
first tab, line feed, form feed, space, / or >; where a start tag opens an element while
none is open, what stands from that start tag to the end of the end tag that closes the
element, or to the end of the line where none does, is removed. A browser reads the opening
of a comment, processing instruction, CDATA section or declaration in a style or script
element as text of the element, so while one is open, such HTML is removed only up to the
first </ after its opening that is followed by the element's name, in any ASCII letter
case, and a tab, line feed, form feed, space, / or >, where it does not close before that
</, and the line is read on from that </. A template element holds HTML, not raw text, and
CommonMark shows such an opening as text where no close follows it, so where the element
opened last of those open is a template and no close follows the opening on the line, the
opening is read as text of the element, the line is read on from the character after its
<, and no code span is read from there on. So "DV<style>x</style>AA",
"DV<script>x</script>AA", "DV<template>x</template>AA",
"DV<template><template></template>x</template>AA", "DV<style><!--</style>AA-->",
"DV<script><?</script>AA?>" and "DV<template><!--</template>AA" name DVAA, while
"DV<template><!--</template>-->AA", "DV<style>x</script>AA",
"DV<style" U+00A0 ">x</style>AA" and "DV<style>x</style" U+00A0
">AA" do not. The line names DVAA when any reading does. On the way, as
CommonMark reads them, the character a \\ escapes and
the text of a code span are kept as text, which no later step reads as markup, HTML, a
link span or a character reference, and the \\ and the backticks around the code span are
removed. A \\ escapes the ASCII punctuation character directly after it and stays before
any other character. A run of backticks, or where a \\ escapes a backtick the run that
starts after it, opens a code span that the next run of as many backticks on the line
closes, and the text between them loses one space at each end when it starts and ends
with a space and holds another character. No HTML starts inside a code span or at an
escaped <, and no escape or code span starts inside HTML. So "DV\\*AA" and "`DV*AA`" read
"DV*AA" and do not name DVAA, as "DV&#42;AA" does not, while "` DV `AA" names DVAA. Going
along the line, no code span is read from the first of these places on, where a backtick
after it could be read another way, and each backtick from there is removed with the
Markdown characters in the second step: a code span whose text holds a |, which starts
another cell in a table row, or a < or &, which a browser reads in an HTML block as the
start of a tag or a character reference; a < at which HTML starts, read with any white
space ending a tag name, that holds a backtick, ' or ", or that runs with no close to the
end of the line, or to the </ it is removed up to in a style or script element as above;
any other < followed by an ASCII character other than a space or tab, when no > follows it
or a backtick, ' or " stands between it and the first > after it; and a ] followed by ( or
[ when no ) or ] follows it with no further ( or [ first, or when a backtick, ', ", \\ or <
stands between them. No code span is read on a line that carries one of the characters
above, nor on the lines after a line on which, read with no link label removed as below and
the text of no element removed, code spans are not read or stop being read, or that holds a
run of backticks that no run closes, up to a blank line (empty or of spaces and tabs
only): a code span, HTML or link span still open at the end of that line could close on
one of them. Going along the line, where a ] that no \\ escapes and that stands in no code
span or HTML is directly followed by a link label, the [ and the text after it to the
first ] that no \\ escapes, with no [ that no \\ escapes before that ], as CommonMark bounds
a label though of any length, the ] is removed with the label when the label is blank,
empty or of white space only, or one that the page holding the line defines, and no HTML,
escape, code span or reference decoded in the first step starts inside the label;
otherwise the ] stays, and the [ and what
follows it are read on. A page defines a label where, once such characters are removed, it
holds a [ that no \\ escapes followed by that label and ]:, two labels being the same when
they are after Unicode case folding, with white space at either end removed and each run
of white space inside read as one space. A label that runs over a line break is read, on
each line after its first, from where the markers end of those of the block quotes and
list items open after its first line that the line holds, outermost first up to the first
it does not hold, as the definition line rule below reads them and as CommonMark reads the
later lines of a paragraph: "> [x" followed by "> d]: x" defines the label x d, as do
"> - [x" followed by ">   d]: x" and "> > [x" followed by "> d]: x", while "[x" followed
by "> d]: x", where no block quote holds the first line, keeps the >. No paragraph or HTML
block is read here, unlike in the definition line rule below: a label whose first line
continues a paragraph without the marker of a block quote that holds the paragraph keeps
that marker on its later lines, where CommonMark drops it. A page holding a definition-like text that
CommonMark does not read as a definition, such as one in a fenced code block, defines the
label here too. Where a ] is so directly followed by a [, the line is also read with no
label removed and, where two or three labels the page defines stand directly after a ] on
it, with each other mix of them removed and kept, and it names DVAA when any of its
readings does. A line holding four or more such labels is read with all of them removed
and with none and, where one to three of them are labels the page defines on no
definition line, with each other mix of those removed and kept and the others removed. A
definition-like text stands on a definition line where its [ starts a line, or the text of
the block quotes and list items that hold the line, after at most three spaces, outside a
fenced code block and an HTML block, where the line continues no paragraph that holds
other text than definitions before it: so "[t]: x" does as a line of its own, also after
one to three spaces, and so do "> [t]: x", "- [t]: x" and "1. [t]: x", while "`[t]: x`",
"[t]: x" after four spaces or a tab, "[t]: x" after "-" and five spaces, and "[t]: x" on a
line in a fenced code block, in an HTML block or directly after a line of text do not. The
page is read line by line, each tab read as the spaces up to the next column that is a
multiple of four. A block quote marker is a > after at most three spaces, with the space
after it if one follows, and a list item marker is a -, + or *, or one to nine digits
followed by . or ), after at most three spaces and followed by a space or the end of the
line. A line holds the open block quotes and list items, outermost first, while it has,
where those before it end on the line, a block quote marker for a block quote, and for a
list item nothing but spaces or an indent that reaches the item's text; the others close,
with the block quotes, list items, paragraph, fenced code block and HTML block they hold,
and a list item opened on a line holding nothing after its marker also closes at a blank
line after it. Unless a fenced code block or an HTML block is open, the line then opens,
where those it holds end, a block quote at each block quote marker and a list item at each
list item marker, up to other text or a thematic break: three or more *, - or _, all the
same, with nothing else but spaces, after at most three spaces. A list item's text starts
after the spaces after its marker where one to four do and text follows them, and one
column after the marker otherwise. A fenced code block runs from a line that, where those
it holds end, after at most three spaces, starts with a run of three or more backticks
with no backtick after it on the line, or of three or more tildes, to the first later line
that holds its block quotes and list items and is, where they end, after at most three
spaces, a run of that character at least as long followed by nothing but spaces, or to the
first line that closes one of them, or to the end of the page. An HTML block runs from a
line that, where those it holds end, after at most three spaces, opens one as CommonMark
0.31.2 reads it: with < and the name pre, script, style or textarea, ended by a space, >
or the end of the line, up to a line holding the end tag of one of these; with "<!--",
"<?", "<!" and an ASCII letter, or "<![CDATA[", up to a line holding "-->", "?>", > or
"]]>"; and with < or "</" and the name of one of the elements CommonMark lists for this,
such as div, ended so or by "/>", or with one whole start or end tag of any name alone on
its line, up to a blank line. It can end on the line that opens it, and ends too at the
first line that closes a block quote or list item holding it and at the end of the page.
Any other text after at most three spaces opens a paragraph, but for a thematic break and
a heading, one to six # followed by a space or the end of the line. Each later line
continues the paragraph, however far indented, and also where it does not hold the block
quotes and list items the paragraph stands in, which then stay open, up to a blank line or
a line that opens a block quote, a list item, a fenced code block or an HTML block or is
such a heading or a thematic break. A whole tag alone on its line opens no HTML block
there unless its name is one CommonMark lists. On a line that holds those block quotes and
list items, a list item marker with no text after it, or with a number other than 1, opens
no list item there, and a run of = or of -, after at most three spaces and followed by
nothing but spaces, ends the paragraph as a heading, unless definitions are all it holds.
A paragraph can start with definitions, one after another: each a label and :, a
destination and, where one follows, a title in quotes or parentheses, each of these two on
the line of what comes before it or the next, up to the end of a line. So "[a]: x"
directly after the line "[t]: x" stands on a definition line, while "[t]: x" and "2. [t]:
x" directly after a line of text do not. So "[x][DV](url)AA", which CommonMark shows as
"[x]DVAA" where the page does not define the label DV, names DVAA, as does
"[x][DV](u)[A][t]A" on a page that defines t, with DV only in a fenced code block, which
CommonMark shows as "[x]DVAA", and "[x][DV](u)[A][t]A [y][a] [z][b]" on such a page that
also defines a and b, which CommonMark shows as "[x]DVAA y z", also where t, a and b are
each defined in a list item or on a block quote line, or DV stands in an HTML block or
directly after a line of text rather than in a fenced code block, while "[DV][dvaa]AA"
names DVAA only where the page defines the label dvaa. Second, going along what remains,
each ] followed by ( is removed with the text after it to the first ) if no further (
comes first, whether or not they make a link, then each
! directly before a [, and then the Markdown characters * _ ~ ` [ ]. Each reading is also
made with no such ] removed with the text after it, as CommonMark shows the ] and the ( as
text where no [ before them opens a link that the ] closes: so "x](DV**AA**)" and
"x](DV<style>x</style>AA)", each shown as "x](DVAA)", name DVAA, and so does
"[x](DV**AA**)", whose link destination CommonMark does not show, as "[x](DVAA)" does as it
stands. Third, its character
references are
decoded, each to the characters it stands for less any such character, so "&#8203;"
(U+200B) leaves nothing, and it is
brought to NFKC with each character Unicode lists as confusable with A, D or V read as
that letter (U+0410 CYRILLIC CAPITAL LETTER A reads as A). So the name written as
"DV&#8203;AA", "**DV**AA", "DV<!-- -->AA", "<b>DV</b>AA", "[DV](url)AA",
"DV![](x.png)AA", "[DV](url "<b" U+00A0 "x=")AA>" or in fullwidth letters does not take
the line out of the check, while "DV!AA" does not name DVAA. On a line that carries one
of the characters above, a combining mark after "DVAA" does not keep the line from naming
DVAA, so "DVAA" U+200B U+0301 names DVAA and the line fails on U+200B. A line that states
one of the matrix.json counts once such characters are removed fails the same way when it
carries one. Each failure names the line, the column of the character's first occurrence
on it, counted in characters from 1, and the character.

The matrix version is read where the README states it as "Version N", as on the line under
the title, or as "Threat Matrix vN", as in the framework citation, each in the letter case
written here, where N is digits separated by dots, such as 1.2. Every occurrence must state
the version in matrix.json as written there, and the README must state the second wording.
On a line holding either wording, each English month name followed by a space and a
four-digit year, such as "September 2026", must be the month and year that CHANGELOG.md gives the
release of that version: the date on the first line of CHANGELOG.md that is "## v", that
version, characters other than digits and a date written YYYY-MM-DD, where a version that
differs only by trailing ".0" parts is the same version (v1.2.0 for 1.2). A line holding
either wording once the characters above are removed fails when it carries one of them, as
a line stating a count does. A version or month worded any other way is not read.

A technique id is "T-" and digits, with an optional "." and digits, such as T-2001, with no
ASCII letter or digit directly before or after it, so "T-1XXX" is not read. Every id on
README.md and its pages, in code as in prose, must be the id of a technique in matrix.json.
Where an id is followed by a space and a parenthesis, as in "T-2001 (Direct Prompt
Injection)", the text up to the first ")" must be that technique's name in matrix.json.
Where an id directly follows a space and "(", as in "Indirect Prompt Injection (T-2002,
initial access, observed in the wild)", the text before them on the line must end with the
technique's name, with no letter, digit, "_" or "-" directly before the name, and each item
after the id up to the ")", each starting ", ", is read: an item that is a tactic name in
any letter case must be the technique's tactic, and an item whose first word is an evidence
tier in any letter case must be the technique's tier. The README must state the technique
citation, "Threat Matrix " and an id. On a line holding it, every id must be the cited one,
so the link names the technique cited, and each four digits standing as a year, as in
"OpenA2A, 2026.", with no ASCII letter, digit, ".", "/" or "-" directly before them and no
ASCII letter, digit, "/", "-", or "." and a digit, directly after them, must be the year
CHANGELOG.md gives the release of the matrix version, read as for the month. A line holding
an id once the characters above are removed fails when it carries one of them, as a line
stating a count does. An id, name, tactic, tier or year written any other way is not read.

The STIX version is read where the README states it as "STIX N", as in "ships as a STIX 2.1
bundle", in the letter case written here, where N is digits separated by dots with no ASCII
letter or digit, or "." and a digit, directly after it. Every occurrence must be the
spec_version that the objects of stix/agent-threat-matrix-bundle.json carry; the check fails
when that file is missing or its objects carry more than one spec_version, and a README that
does not state the STIX version passes. A line holding the wording once the characters above
are removed fails when it carries one of them, as a line stating a count does. A STIX version
worded any other way is not read.

The field table's row for ``wildPrevalence`` and ``wildSampleCount`` is read where a line
starts ``| `wildPrevalence`, `wildSampleCount` |``, spaced exactly as shown; a row written
any other way is not read, and the README must state one. Its description cell, the text
after that first cell up to the next "|" that no backslash escapes or to the end of the
line, must hold three sentences of the two field descriptions in
schema/threat-matrix-v1.2.schema.json, each exactly as the schema states it and as a whole
sentence of the cell: the sentence of the ``wildPrevalence`` description that contains
"callbacks per page visit", the one that contains "not a production attack rate", and the
sentence of the ``wildSampleCount`` description that contains "the callbacks plus the page
visits". A sentence is a piece of a description split on ". ", a period and a space,
keeping its period, and a "|" in it is written "\\|" in the cell, as a table cell needs.
The cell's sentences are the pieces of its text split the same way, once spaces and tabs at
either end are removed, and each of the three must be one of them. Each of the three must
also be the one sentence of its description that contains those words: a description that
holds no such sentence or more than one fails the check, naming the words, and so does a
schema that is missing, does not parse or holds no such description. Every row read is
checked. The sentences are read from the schema, not typed in the checker, so after an edit
to one of them in the schema the check fails until the row holds the edited sentence as one
of its own, as it does once the row is copied again. That includes an edit that leaves the
edited sentence inside the row's copy of the old one, such as one that only removes words
from the start of the sentence.

Exit 0 when every claim matches the data, 1 otherwise. ``--help`` (or ``-h``) prints
the usage and exits 0. Any other argument, such as a mistyped ``--fixx``, prints the
usage and exits 2 without checking or writing anything. Help takes precedence over an
argument the script does not know: given together in either order, as in
``--fixx --help`` or ``-h --bogus``, they print the usage and exit 0, again without
checking or writing anything. A read of matrix.json that raises an OSError, a ValueError or
a RecursionError (see ``read_matrix``) is reported in one line on standard error,
``matrix.json is missing or does not parse: <reason>``, and the run exits 1 without
checking or writing anything. So is a matrix.json that parses but does not hold what this
check needs from it (see ``SHAPE``), in the line
``matrix.json parses but has the wrong shape: <reason>``: an object whose ``techniques``
array holds objects with a string ``id`` and ``name`` and a ``tactic``, ``family`` and
``evidenceTier`` that are each absent, null or a string, whose ``tactics`` array holds
objects with a string ``id`` and ``name`` and an ``order``, and whose ``attackClasses``, when
present, is an array of objects with a string ``id``, ``category`` and ``description`` and
``techniques`` that are absent, null or an array of strings.
"""

import argparse
import bisect
import html
import itertools
import json
import pathlib
import re
import string
import sys
import unicodedata

# The docstring's first line, held apart so --help still works under python3 -OO.
DESCRIPTION = "Assert every counted claim in README.md and its pages matches matrix.json."

ROOT = pathlib.Path(__file__).resolve().parent.parent
MATRIX = ROOT / "matrix.json"
RELATED = ROOT / "related-projects.json"
CHANGELOG = ROOT / "CHANGELOG.md"
# The committed STIX bundle, whose objects carry the spec_version the README states.
STIX_BUNDLE = ROOT / "stix" / "agent-threat-matrix-bundle.json"
# The schema whose field descriptions the README's wildPrevalence, wildSampleCount row copies.
SCHEMA = ROOT / "schema" / "threat-matrix-v1.2.schema.json"

# The field table's row for the wild prevalence pair, read where a line starts with this
# text, and the sentences its description cell copies from the schema: for each, the field
# whose description holds it and the words that pick it out there, in the order the row
# states them.
WILD_ROW = "| `wildPrevalence`, `wildSampleCount` |"
WILD_SENTENCES = (
    ("wildPrevalence", "callbacks per page visit"),
    ("wildPrevalence", "not a production attack rate"),
    ("wildSampleCount", "the callbacks plus the page visits"),
)

# README.md and the pages that took its reference text, read as one text in this order.
PAGES = (
    "README.md",
    "docs/overview.md",
    "docs/use-cases.md",
    "docs/attack-classes.md",
    "docs/cross-framework-mapping.md",
    "docs/attack-paths.md",
    "docs/evidence-tiers.md",
    "docs/schema.md",
    "CONTRIBUTING.md",
)

CLASS_BEGIN = "<!-- BEGIN GENERATED: attack-class-tables -->"
CLASS_END = "<!-- END GENERATED: attack-class-tables -->"

# Section labels for matrix.json attackClasses[].category. A category missing here
# is titled from its slug, so a new category still renders.
CATEGORY_LABELS = {
    "governance": "Governance",
    "supply-chain": "Supply Chain",
    "infrastructure": "Infrastructure",
    "nemoclaw": "NemoClaw-Specific",
    "identity": "Identity",
    "sandbox": "Sandbox",
}

# The evidence tiers, each with one row in the README evidence-tier table.
TIERS = ("observed", "validated", "adapted")

# Related-project figures other than DVAA's, read on every README line: the project and
# field each is pinned under in related-projects.json, and the wording that states it.
RELATED_WORDINGS = (
    ("hackmyagent", "staticChecks", r"\b(\d+) static checks\b"),
    ("hackmyagent", "attackPayloads", r"\b(\d+) (?:attack )?payloads\b"),
    ("oasb", "controls", r"\b(\d+) controls\b"),
    ("oasb", "domains", r"\b(\d+) domains\b"),
)

# The wordings that state the matrix version, each with whether the README must state it:
# the line under the title ("**Version 1.2**") and the framework citation.
VERSION_WORDINGS = (
    (r"\bVersion (\d+(?:\.\d+)*)", False),
    (r"\bThreat Matrix v(\d+(?:\.\d+)*)", True),
)
MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August",
          "September", "October", "November", "December")
MONTH_YEAR = re.compile(r"\b(" + "|".join(MONTHS) + r") (\d{4})\b")
# A CHANGELOG.md release heading, "## v1.2.0 (2026-09-08)": its version, and the year and
# month of the first date after it.
RELEASE_HEADING = re.compile(r"(?m)^## v(\d+(?:\.\d+)*)(?!\d)[^\n\d]*(\d{4})-(\d{2})-\d{2}")
# The STIX version as the README states it, "STIX 2.1", with no ASCII letter or digit, or
# "." and a digit, directly after it, so "STIX 2.1a" is not read as 2.
STIX_VERSION = re.compile(r"\bSTIX (\d+(?:\.\d+)*)(?![A-Za-z0-9]|\.\d)")

# A technique id as the README writes one, "T-2001" or "T-2001.001", with no ASCII letter or
# digit directly before or after it: "T-1XXX" in CONTRIBUTING.md is not an id.
TECHNIQUE_ID = re.compile(r"(?<![A-Za-z0-9])T-\d+(?:\.\d+)?(?![A-Za-z0-9])")
# The technique citation, "AI Agent Threat Matrix T-2001 (...)": the id it cites.
TECHNIQUE_CITATION = re.compile(r"\bThreat Matrix (" + TECHNIQUE_ID.pattern + ")")
# A technique id followed by a space and a parenthesis, "T-2001 (Direct Prompt Injection)":
# the text in it, which names the technique.
NAME_AFTER = re.compile(r" \(([^()]*)\)")
# The items after a technique id that opens a parenthesis, "(T-2002, initial access,
# observed in the wild)": each ", " and the text after it, up to the ")" that closes it.
ITEMS_AFTER = re.compile(r"((?:, [^,()]+)*)\)")
# A four-digit year on its own, "OpenA2A, 2026.": no ASCII letter, digit, ".", "/" or "-"
# directly before it, and no ASCII letter, digit, "/" or "-", or a "." and a digit, after.
YEAR = re.compile(r"(?<![A-Za-z0-9./-])\d{4}(?![A-Za-z0-9/-]|\.\d)")

# Letters (category Lo) that render as blank space. Each is a word character, so a DVAA
# wording directly beside one is not read, and neither is a matrix.json count wording
# bounded by \b, which does not hold between a filler and a digit or letter beside it.
HANGUL_FILLERS = (
    "\N{HANGUL CHOSEONG FILLER}\N{HANGUL JUNGSEONG FILLER}"
    "\N{HANGUL FILLER}\N{HALFWIDTH HANGUL FILLER}"
)

# The combining marks (category Mn) Unicode lists as default ignorable code points, which
# render as nothing: U+034F COMBINING GRAPHEME JOINER, two Khmer inherent vowels, the
# Mongolian free variation selectors and the variation selectors, 263 code points.
IGNORABLE_MARKS = frozenset(
    chr(code)
    for low, high in ((0x034F, 0x034F), (0x17B4, 0x17B5), (0x180B, 0x180D), (0x180F, 0x180F),
                      (0xFE00, 0xFE0F), (0xE0100, 0xE01EF))
    for code in range(low, high + 1)
)

# The code points Unicode lists as default ignorable without assigning them (category Cn):
# U+2065, U+FFF0 to U+FFF8 and the unassigned part of the tag and variation selector
# blocks, 3,769 code points. A renderer may draw one as nothing.
UNASSIGNED_IGNORABLES = frozenset(
    chr(code)
    for low, high in ((0x2065, 0x2065), (0xFFF0, 0xFFF8), (0xE0000, 0xE0000),
                      (0xE0002, 0xE001F), (0xE0080, 0xE00FF), (0xE01F0, 0xE0FFF))
    for code in range(low, high + 1)
)

# Raw HTML and text that only starts like it: a comment, processing instruction, CDATA
# section or declaration, each from its opening to the first close after that opening, or
# to the end of the line when none follows, and a tag from "<" or "</" and a name to a ">"
# right after the name or, after "/" or white space, to the first ">" before any "<".
# CommonMark reads a comment, processing instruction, CDATA section or declaration as raw
# HTML only when its close follows, on this line or a later one, so it shows "DV<!-- AA"
# or "DV<!X AA" as text when no line closes it. The tag alternative does not read
# attributes, so it also matches '<b x=")AA>' and '</b ")AA>', which CommonMark shows as
# text, while it ends a tag at a ">" in a quoted attribute value and finds no tag where a
# "<" in one comes first, as in '<b x="<">', which QUOTED_HTML reads as a tag. White space
# is what \s matches: a space, a tab or any other character Unicode lists as white space,
# such as U+00A0 NO-BREAK SPACE, which CommonMark does not take inside a tag. An autolink
# such as <https://example.org> is not matched and stays. A tag ends at the first ">"
# before any "<", so a failed match scans no further than the next "<" and the pattern
# reads a line in linear time.
RAW_HTML = re.compile(
    r"<!--.*?(?:-->|$)|<\?.*?(?:\?>|$)|<!\[CDATA\[.*?(?:\]\]>|$)|<![A-Za-z][^>]*(?:>|$)"
    r"|</?[A-Za-z][A-Za-z0-9-]*(?:[\s/][^<>]*)?>"
)

# RAW_HTML with a tag name ending at a space, a tab, "/" or ">" only, so "<b" U+00A0 "x>" is
# not removed as a tag. The other ASCII white space characters are control characters,
# removed before a line is read.
SPACE_OR_TAB_HTML = re.compile(
    RAW_HTML.pattern.replace(r"(?:[\s/][^<>]*)?>", r"(?:[ \t/][^<>]*)?>"))

# A tag name followed by white space other than a space or tab, such as U+00A0 NO-BREAK
# SPACE: only on a line that holds one do RAW_HTML and SPACE_OR_TAB_HTML remove different
# text.
OTHER_SPACE_AFTER_TAG_NAME = re.compile(r"</?[A-Za-z][A-Za-z0-9-]*[^\S \t]")

# RAW_HTML with a tag read as a browser reads one in an HTML block: a tag name of an ASCII
# letter followed by any characters other than a tab, line feed, form feed, space, "/" and
# ">", where those six characters alone end a tag name, and after the name and a tab, line
# feed, form feed, space or "/", the text to the first ">", past any "<", which a browser
# reads there as part of an attribute name or value. "<x\>" is a tag named "x\", "<D\\</b>"
# a tag named "d\\<" with an attribute "b", "<x" U+00A0 "<y>" a tag named "x" U+00A0 "<y",
# and "<a <b>" a tag named "a" with an attribute "<b", so "DV<x\>AA", "D<D\\</b>VAA",
# "DV<x" U+00A0 "<y>AA" and "DV<a <b>AA" between "<div>" and "</div>" show "DVAA". After the
# name, only a tab, line feed, form feed, space or "/" lets the tag run on to a ">", so a
# match takes the name to the first of the six: no shorter name is followed by one of them.
# A tag ends at the first ">" after it, as RAW_HTML ends one, also where that ">" stands in
# a quoted attribute value, which QUOTED_HTML passes over.
HTML_BLOCK_HTML = re.compile(RAW_HTML.pattern.replace(
    r"[A-Za-z0-9-]*(?:[\s/][^<>]*)?>", r"[^\t\n\f />]*(?:[\t\n\f /][^>]*)?>"))

# A tag name followed by a character other than an ASCII letter, digit, hyphen, tab, line
# feed, form feed, space, "/" or ">", such as "\", "<" or U+00A0 NO-BREAK SPACE, and a tag
# name followed by a tab, line feed, form feed, space or "/" and then by a "<" before any
# ">": only on a line that holds one of the two do RAW_HTML and HTML_BLOCK_HTML remove
# different text.
OTHER_CHARACTER_IN_TAG_NAME = re.compile(r"</?[A-Za-z][A-Za-z0-9-]*[^A-Za-z0-9\t\n\f />-]")
LESS_THAN_AFTER_TAG_NAME = re.compile(r"</?[A-Za-z][A-Za-z0-9-]*[\t\n\f /][^<>]*<")

# The tag name HTML_BLOCK_HTML reads from its first letter.
HTML_BLOCK_TAG_NAME = re.compile(r"[^\t\n\f />]*")


class HtmlBlockHtml:
    """The HTML `HTML_BLOCK_HTML` matches, with `match` as a compiled pattern has it, read
    over a line in linear time. A tag there, from "<" or "</" and an ASCII letter, runs past
    any "<" in its name and attributes to the first ">" after it, so it finds a ">" exactly
    where one stands after its "<" on the line: a tag after the last ">" finds none, and
    looked for from each "<" on a line of "<a", every look would scan to the end of the
    line. Where the last ">" of the line stands is held for the line last read, and a tag
    after it is not looked for. That place turns on the line alone, so one instance gives
    what the pattern gives however many times it reads a line, and also in readings that
    pass over different parts of the line, as the reading that removes a link label passes
    over the label and the reading that removes none does not: `names` reads a line with one
    instance in each of its label readings, and in the readings that remove the text of
    style, script and template elements."""

    def __init__(self):
        self.text, self.last = None, -1

    def match(self, text, pos):
        letter = pos + 2 if text.startswith("</", pos) else pos + 1
        if letter < len(text) and text[letter] in string.ascii_letters:
            if text is not self.text:
                self.text, self.last = text, text.rfind(">")
            if self.last < pos:
                return None
        return HTML_BLOCK_HTML.match(text, pos)


# RAW_HTML with each '"' or "'" in a tag after the "/" or white space that follows its name
# passed over whole with the text up to the next such quote, as an attribute value in
# quotes, which CommonMark and a browser read past any "<" or ">" it holds: '<b x="<">' and
# "<b title='>'>" are tags, so 'DV<b x="<">AA' and "DV<b title='>'>AA" show "DVAA". A quote
# that no such quote follows on the line is read as any other character, so '<b x=")AA>' is
# removed as RAW_HTML removes it. A quote is read so wherever it stands in a tag, not only
# after an "=" as CommonMark reads a value: read only there, a tag that starts inside a
# quoted value of another can fall into step with it and read the rest of the line again,
# and a line of 120,010 characters built so took about 17 s.
QUOTED_HTML = re.compile(RAW_HTML.pattern.replace(
    r"[\s/][^<>]*", r"""[\s/](?:[^<>"']|"[^"]*"|'[^']*'|"(?![^"]*")|'(?![^']*'))*"""))

# A tag name followed by "/" or white space and then, before any "<" or ">", by a quote:
# only on a line that holds one do RAW_HTML and QUOTED_HTML remove different text.
QUOTE_AFTER_TAG_NAME = re.compile(r"""</?[A-Za-z][A-Za-z0-9-]*[\s/][^<>"']*["']""")

# QUOTED_HTML with a tag read as HTML_BLOCK_HTML reads one, as a browser reads a tag in an
# HTML block, where it reads the tag name, each quoted attribute value and each "<" after
# the name at once: each '"' or "'" in a tag after the tab, line feed, form feed, space or
# "/" that ends its name is passed over whole with the text up to the next such quote on
# the line, and the tag runs past any "<" to the first ">" that stands in no such value, so
# 'DV<x\ y=">">AA' and 'DV<b x=">" <c>AA' between "<div>" and "</div>" show "DVAA", the
# first a tag named "x\" holding the value ">", the second a tag "b" holding it with an
# attribute "<c" after it. Only on a line holding a quote does it remove other text than
# HTML_BLOCK_HTML.
HTML_BLOCK_QUOTED_HTML = re.compile(QUOTED_HTML.pattern.replace(
    r"""[A-Za-z0-9-]*(?:[\s/](?:[^<>"']""", r"""[^\t\n\f />]*(?:[\t\n\f /](?:[^>"']"""))


class HtmlBlockQuotedHtml:
    """The HTML `HTML_BLOCK_QUOTED_HTML` matches, with `match` as a compiled pattern has it,
    read over a line in linear time. A tag name there can hold a quote, which opens no value
    there, so a tag that starts inside a quoted value of another can fall into step with it
    at that quote and read on with it to the same place: tried at each "<" of 'DV<a x="'
    followed by '<a" x="' 20,000 times and "AA", the pattern reads on to the end of the line
    from each, as it does from each "<" of "DV" followed by '<a x=">" ' many times and "AA",
    where a tag runs past each "<" after its name and a space and no ">" stands in no
    value. For each line it reads, an instance notes once, going back from the end, where
    a tag name from each place ends, at the first tab, line feed, form feed, space, "/" or
    ">", and where the text of a tag from each place stops, at the first ">" that stands in
    no quoted value, past any "<", or at the end of the line. A tag from "<" or "</" and an
    ASCII letter then ends at the ">" that ends its name, or at the ">" where the text after
    the tab, line feed, form feed, space or "/" that ends its name stops, and is none where
    that text runs to the end of the line, each found in constant time; the pattern is
    matched only over a tag so found, from its "<" to its ">", where it gives what it gives
    over the whole line. Any other "<" is read with the pattern itself, which matches a
    comment, processing instruction, CDATA section or declaration there, to its close or to
    the end of the line, or nothing."""

    def __init__(self):
        self.text, self.name_ends, self.stops = None, [], []

    def read(self, text):
        """Note, for each place in `text` and its end, where a tag name from there ends and
        where the text of a tag from there stops."""
        n = len(text)
        name_ends, stops = [n] * (n + 1), [n] * (n + 1)
        # The next '"' and the next "'" after the place read, or n where none follows.
        after = {'"': n, "'": n}
        for k in range(n - 1, -1, -1):
            c = text[k]
            name_ends[k] = k if c in "\t\n\f />" else name_ends[k + 1]
            if c == ">":
                stops[k] = k
            elif c in after and after[c] < n:
                stops[k] = stops[after[c] + 1]
            else:
                stops[k] = stops[k + 1]
            if c in after:
                after[c] = k
        self.text, self.name_ends, self.stops = text, name_ends, stops

    def match(self, text, pos):
        letter = pos + 2 if text.startswith("</", pos) else pos + 1
        if not (text.startswith("<", pos) and letter < len(text)
                and text[letter] in string.ascii_letters):
            return HTML_BLOCK_QUOTED_HTML.match(text, pos)
        if text is not self.text:
            self.read(text)
        end = self.name_ends[letter + 1]
        if end < len(text) and text[end] != ">":
            end = self.stops[end + 1]
        if end == len(text):
            return None
        return HTML_BLOCK_QUOTED_HTML.match(text, pos, end + 1)

# The elements a browser shows no text of, named in lower case: a style or script element
# holds raw text, which runs to an end tag of its name, and the content of a template
# element is not rendered. "DV<style>x</style>AA" shows "DVAA".
HIDDEN_ELEMENTS = frozenset({"style", "script", "template"})

# The elements of HIDDEN_ELEMENTS that hold raw text, inside which no tag opens an element:
# in "<style><template></style>" the template is text, and so is the first "</template>" in
# "<template><style></template></style></template>", where the last end tag closes the
# template.
RAW_TEXT_ELEMENTS = frozenset({"style", "script"})

# For each element of RAW_TEXT_ELEMENTS, "</" followed by its name, in any ASCII letter case,
# and a tab, line feed, form feed, space, "/" or ">". A comment, processing instruction, CDATA
# section or declaration that opens in such an element is read only up to the first of these
# after its opening where it does not close before it (`step_one`): a browser reads its
# opening as text of the element, so "DV<style><!--</style>AA-->" shows "DVAA-->".
RAW_TEXT_END = {name: re.compile(f"</{name}(?=[\\t\\n\\f />])", re.IGNORECASE | re.ASCII)
                for name in RAW_TEXT_ELEMENTS}

# "<" or "</" and the name of a tag that RAW_HTML, SPACE_OR_TAB_HTML, HTML_BLOCK_HTML or
# QUOTED_HTML matches, read whichever pattern matched the tag as HTML_BLOCK_HTML reads a tag
# name, with HTML_BLOCK_TAG_NAME after its first letter: an ASCII letter followed by any
# characters other than a tab, line feed, form feed, space, "/" and ">", the six characters
# at which a browser ends one. RAW_HTML and QUOTED_HTML also end a name at U+00A0 NO-BREAK
# SPACE or U+3000 IDEOGRAPHIC SPACE, and a tag either removes there is named past that
# character: "<style" U+00A0 ">" opens no style element, and "</style" U+00A0 ">" closes
# none, which a browser reads as text inside a style element.
TAG_START = re.compile(r"<(/?)([A-Za-z]" + HTML_BLOCK_TAG_NAME.pattern + ")")

# A "<" followed by the name of an element in HIDDEN_ELEMENTS, in any ASCII letter case: a
# line that holds none holds no start tag of one, and the reading that removes their text
# reads it as the others do.
HIDDEN_ELEMENT_START = re.compile(r"<(?:style|script|template)", re.IGNORECASE | re.ASCII)

# A "]" followed by "(" with the text after it to the first ")" if no further "(" comes
# first, which the second step removes whether or not they make a link: "[DV](url)AA" shows
# "DVAA". Each reading is also made with every such span kept, as CommonMark shows the "]"
# and the "(" as text where no "[" before them opens a link that the "]" closes:
# "x](DV**AA**)" shows "x](DVAA)".
PAREN_SPAN = re.compile(r"\]\([^()]*\)")

# PAREN_SPAN, or a "]" followed by "[" with the text after it to the first "]" if no further
# "[" comes first: where a "]" followed by "(" or "[" starts neither, or the one it starts
# holds a character in LINK_UNSURE, the first step stops reading code spans. Whether a "]"
# followed by "[" is removed with the label after it is read apart from this (`label_end`).
LINK_TARGET = re.compile(PAREN_SPAN.pattern + r"|\]\[[^\[\]]*\]")

# The most labels the page defines, each directly after a "]", that a line can hold for
# `label_removals` to read it with every mix of them removed and kept, which is at most
# 2 to the power of this many readings of the line; and, on a line holding more, the most
# of them in `unsure_labels` for it to read the line with every mix of those removed and
# kept and the others removed.
MIXED_LABELS = 3

# Block structure where `definition_starts` reads it, each pattern matched in a line from
# where the markers of the block quotes and list items that hold it end, with each tab read
# as the spaces up to the next column that is a multiple of four.
# A line that opens or closes a fenced code block: up to three spaces, a run of three or
# more backticks or tildes, and the rest of the line. A backtick run opens a block only
# where the rest of its line holds no backtick, and a run closes the open block only where
# it is of that block's character, at least as long as the run that opened it, with
# nothing but spaces in the rest of its line.
FENCE = re.compile(r" {0,3}(`{3,}|~{3,})(.*)")
# A block quote marker: up to three spaces and ">", with the space after it if one follows.
QUOTE_MARKER = re.compile(r" {0,3}> ?")
# A list item marker: up to three spaces and "-", "+", "*", or one to nine digits followed
# by "." or ")", then the spaces after it, of which it needs one unless the line ends there.
LIST_MARKER = re.compile(r" {0,3}(?:[-+*]|[0-9]{1,9}[.)])( *)")
SPACES = re.compile(" *")
# A heading of one to six "#", which no line continues, and the line under a paragraph that
# makes a heading of it: a run of "=" or of "-" and nothing else but spaces.
ATX_HEADING = re.compile(r" {0,3}#{1,6}(?: |$)")
SETEXT_UNDERLINE = re.compile(r" {0,3}(?:=+|-+) *$")

# The elements whose start or end tag opens an HTML block, whatever follows the tag name's
# end, as CommonMark 0.31.2 lists them.
HTML_BLOCK_NAMES = (
    "address|article|aside|base|basefont|blockquote|body|caption|center|col|colgroup|dd|"
    "details|dialog|dir|div|dl|dt|fieldset|figcaption|figure|footer|form|frame|frameset|"
    "h[1-6]|head|header|hr|html|iframe|legend|li|link|main|menu|menuitem|nav|noframes|ol|"
    "optgroup|option|p|param|search|section|summary|table|tbody|td|tfoot|th|thead|title|tr|"
    "track|ul"
)
# How an HTML block can open, after up to three spaces, each with what the line that ends
# it holds, or None where a blank line ends it: the seven kinds CommonMark reads, in its
# order. A line that opens a block of the first five can end it too.
HTML_BLOCKS = tuple((re.compile(" {0,3}" + opening, re.ASCII),
                     close and re.compile(close, re.ASCII)) for opening, close in (
    (r"<(?i:script|pre|style|textarea)(?:[ >]|$)", r"</(?i:script|pre|style|textarea)>"),
    (r"<!--", r"-->"),
    (r"<\?", r"\?>"),
    (r"<![A-Za-z]", r">"),
    (r"<!\[CDATA\[", r"\]\]>"),
    (rf"</?(?i:{HTML_BLOCK_NAMES})(?:[ >]|/>|$)", None),
    # One whole start or end tag of any name, alone on its line. This kind alone does not
    # open directly after a line of a paragraph.
    (r"""<(?:[A-Za-z][A-Za-z0-9-]*"""
     r"""(?: +[A-Za-z_:][A-Za-z0-9_.:-]*(?: *= *(?:[^ "'=<>`]+|'[^']*'|"[^"]*"))?)*"""
     r""" */?|/[A-Za-z][A-Za-z0-9-]* *)> *$""", None),
))

# What follows the label of a link reference definition, read in a paragraph whose lines
# have no space at either end: ":", a destination, "<" and ">" with the text between them or
# a run of characters other than spaces, and a title in quotes or parentheses if one
# follows, each on the line of what comes before it or the next, to the end of a line.
# Parentheses in a destination, which CommonMark reads only in pairs, are read as other
# characters are.
DEFINITION_REST = re.compile(
    r""": *(?:\n *)?(?:<(?:[^<>\\\n]|\\.)*>|[^ <\n][^ \n]*)"""
    r"""(?:(?: +|\n)(?:"(?:[^"\\]|\\[\s\S])*"|'(?:[^'\\]|\\[\s\S])*'"""
    r"""|\((?:[^()\\]|\\[\s\S])*\)))? *(?:\n|$)""")

# A "!" directly before a "[", removed so that an image reads as its alternative text:
# "DV![](x.png)AA" names DVAA, while "DV!AA" does not.
IMAGE = re.compile(r"!(?=\[)")

# Markdown characters that mark up text without showing: emphasis, strikethrough, code
# span and link text delimiters. A backslash is not one: the first step removes each that
# escapes a character, and any other shows.
MARKUP = str.maketrans("", "", "*_~`[]")

# The ASCII punctuation characters, which a backslash escapes.
PUNCTUATION = frozenset(string.punctuation)

# Each printable ASCII character other than the space mapped to its fullwidth form, U+FF01
# to U+FF5E. The first step writes what it keeps as text in these forms, which no later
# step reads as markup, HTML, a link span or a character reference, and NFKC in the third
# step brings each back to the ASCII character.
AS_TEXT = {code: code + 0xFEE0 for code in range(0x21, 0x7F)}

# A run of backticks.
BACKTICKS = re.compile(r"`+")

# The characters that stop code spans being read where they stand in the text of a code
# span: a "|" starts another cell in a table row, and in an HTML block a browser reads a
# "<" as the start of a tag and a "&" as the start of a character reference.
SPAN_UNSURE = frozenset("|<&")

# The characters that stop code spans being read where they stand in HTML, or between a
# "<" that starts none and the first ">" after it: a backtick there could open a code span
# or stand inside HTML, and a quote could hold a ">" that does not end a tag.
HTML_UNSURE = frozenset("`'\"")

# The characters that stop code spans being read where they stand between a "](" and the
# first ")" after it, or a "][" and the first "]": a link title, an escaped parenthesis
# or a destination in "<" and ">" can run past that ")".
LINK_UNSURE = frozenset("`'\"\\<")

# The kinds of HTML that run to the end of the line when no close follows, each as its
# opening and close; the declaration comes last, as "<!" opens the others too.
HTML_CLOSES = (("<!--", "-->"), ("<?", "?>"), ("<![CDATA[", "]]>"), ("<!", ">"))

# A control character, which no line read for the name holds, put before a combining mark
# written after something other than a letter or another mark, and before a character
# reference to a mark: "DVAA" `BREAK` U+20DD holds "DVAA" with no mark directly after it.
BREAK = "\x01"

# A named, decimal or hexadecimal character reference, as CommonMark reads one.
REFERENCE = re.compile(r"&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});")

# A decimal or hexadecimal character reference of any number of digits, the closing ";"
# optional, as a browser reads a numeric character reference in an HTML block: between
# "<div>" and "</div>", "DVA&#65" and "DVA&#x41" show "DVAA", while CommonMark shows each
# as written in a paragraph. A browser reads it where it stands as written, before any tag
# is read, so its digits end at the first character after them that is not such a digit:
# "&#x30<b>D<x\>VAA" shows "0DVAA", where "<" ends "&#x30".
HTML_BLOCK_REFERENCE = re.compile(r"&#(?:[0-9]+|[xX][0-9A-Fa-f]+);?")

# The characters Unicode lists as confusable with A, D, V or a run of them, other than
# those NFKC already maps to such letters: every code point whose UTS #39 skeleton in the
# confusables data of Unicode 17.0 is such a run and that NFKC leaves unchanged, 26 code
# points. With NFKC first, every code point whose skeleton is such a run reads as it.
CONFUSABLES = {
    0x0391: "A", 0x0410: "A", 0x0474: "V", 0x0667: "V", 0x06F7: "V", 0x13A0: "D",
    0x13AA: "A", 0x13D9: "V", 0x142F: "V", 0x15C5: "A", 0x15DE: "D", 0x15EA: "D",
    0x2D38: "V", 0xA4D3: "D", 0xA4E6: "V", 0xA4EE: "A", 0xA6DF: "V", 0xA732: "AA",
    0xA738: "AV", 0xA73A: "AV", 0x102A0: "A", 0x1051D: "V", 0x118A0: "V", 0x16F08: "V",
    0x16F40: "A", 0x1D20D: "V",
}


def is_mark(code):
    """Whether code point `code` is a combining mark (Unicode category M: Mn, Mc or Me).
    A value outside 0 to sys.maxunicode is no code point, so it is no mark."""
    return 0 <= code <= sys.maxunicode and unicodedata.category(chr(code)).startswith("M")


def combining_marks_in(text):
    """A regex character class body holding, as one range each, the runs of consecutive
    combining marks that hold a mark occurring in `text`. A mark that occurs nowhere in
    `text` can stand beside no wording in it, so the class need not hold every mark there
    is. Listed one by one, each mark outside the Basic Multilingual Plane is a separate
    entry that every test of the class walks; as runs, the class has no more ranges than
    a table of every mark."""
    ranges = []
    for code in sorted(ord(c) for c in set(text) if is_mark(ord(c))):
        if ranges and code <= ranges[-1][1]:
            continue
        lo = hi = code
        while is_mark(lo - 1):
            lo -= 1
        while is_mark(hi + 1):
            hi += 1
        ranges.append((lo, hi))
    return "".join(f"\\U{lo:08x}-\\U{hi:08x}" for lo, hi in ranges)


def table_cell(text):
    """A matrix.json string as one Markdown table cell. A spaced em dash becomes a
    colon, as on the attack-classes/ pages, and a pipe is escaped."""
    return text.replace(" — ", ": ").replace("|", "\\|")


def render_class_tables(matrix, base=""):
    """The family tables: one per category, in order of first appearance in matrix.json,
    families sorted by id. Each entry of the top-level attackClasses is a family, and the
    tables call it one: a heading counts the families of its category, and the first
    column is headed "Family". Members are the techniques the family declares plus those
    whose family it is, as on the family pages. A technique's attackClass is a canonical
    attack class, not an entry of these tables, so it is not read. `base` leads each link
    from the page holding the tables to the repository root ("../" for a page in docs/)."""
    primary = {}
    for t in matrix["techniques"]:
        primary.setdefault(t.get("family"), set()).add(t["id"])

    by_category = {}
    for cls in matrix.get("attackClasses", []):
        by_category.setdefault(cls["category"], []).append(cls)

    sections = []
    for category, classes in by_category.items():
        label = CATEGORY_LABELS.get(category, category.replace("-", " ").title())
        noun = "family" if len(classes) == 1 else "families"
        lines = [
            f"### {label} ({len(classes)} {noun})",
            "| Family | Description | Techniques |",
            "|--------|-------------|------------|",
        ]
        for cls in sorted(classes, key=lambda c: c["id"]):
            members = sorted(set(cls.get("techniques") or []) | primary.get(cls["id"], set()))
            lines.append(
                f"| [{cls['id']}]({base}attack-classes/{cls['id']}.md) "
                f"| {table_cell(cls['description'])} | {', '.join(members)} |"
            )
        sections.append("\n".join(lines))
    return f"{CLASS_BEGIN}\n\n" + "\n\n".join(sections) + f"\n\n{CLASS_END}"


def class_block_span(readme):
    """(start, end) offsets of the generated block including its markers, or None
    unless each marker occurs exactly once, BEGIN first."""
    if readme.count(CLASS_BEGIN) != 1 or readme.count(CLASS_END) != 1:
        return None
    start = readme.index(CLASS_BEGIN)
    end = readme.index(CLASS_END)
    if end < start:
        return None
    return start, end + len(CLASS_END)


def outside_class_block(readme):
    """The README with the generated block, markers included, reduced to its line breaks,
    so a match offset still converts to its README line number; the README as it is when
    `class_block_span` finds no block."""
    span = class_block_span(readme)
    if span is None:
        return readme
    start, end = span
    return readme[:start] + "\n" * readme.count("\n", start, end) + readme[end:]


class Pages:
    """README.md and each page in PAGES that exists, read as one text: each page in turn,
    each ending in a line break, so no line of one page runs into the next. A line of the
    text is named by its page and its line on that page."""

    def __init__(self, root):
        self.names, self.texts, self.missing = [], [], []
        for name in PAGES:
            path = root / name
            if path.is_file():
                self.names.append(name)
                self.texts.append(path.read_text(encoding="utf-8"))
            else:
                self.missing.append(name)
        parts = [text if text.endswith("\n") else text + "\n" for text in self.texts]
        self.starts, self.first_lines = [], []
        offset, line = 0, 1
        for part in parts:
            self.starts.append(offset)
            self.first_lines.append(line)
            offset += len(part)
            line += part.count("\n")
        self.text = "".join(parts)

    def page_of(self, offset):
        """The index of the page holding the character at `offset` of the text."""
        return bisect.bisect_right(self.starts, offset) - 1

    def where(self, line):
        """Line `line` of the text as "<page>:<line on that page>"."""
        i = bisect.bisect_right(self.first_lines, line) - 1
        return f"{self.names[i]}:{line - self.first_lines[i] + 1}"


def link_base(name):
    """The path from page `name` to the repository root: "" for README.md, "../" for a
    page in docs/."""
    return "../" * name.count("/")


def class_block(pages):
    """(page index, start, end) of the generated block, offsets in `pages.text` including
    its markers, or None unless each marker occurs exactly once, BEGIN first, both on one
    page."""
    span = class_block_span(pages.text)
    if span is None or pages.page_of(span[0]) != pages.page_of(span[1] - 1):
        return None
    return (pages.page_of(span[0]), *span)


def check_class_tables(matrix, pages):
    """Failure lines for the generated family block; empty when it is current."""
    block = class_block(pages)
    if block is None:
        return [
            f"README.md and the pages in PAGES: the family tables need exactly one "
            f"'{CLASS_BEGIN}' followed by exactly one '{CLASS_END}', both on one page"
        ]
    page, start, end = block
    have = pages.text[start:end].split("\n")
    want = render_class_tables(matrix, link_base(pages.names[page])).split("\n")
    first_line = pages.text.count("\n", 0, start) + 1
    for i, (h, w) in enumerate(zip(have, want)):
        if h != w:
            return [
                f"{pages.where(first_line + i)}: the family tables differ from "
                f"matrix.json (expected \"{w}\"); run python3 scripts/check_readme_claims.py --fix"
            ]
    if len(have) != len(want):
        line = first_line + min(len(have), len(want))
        return [
            f"{pages.where(line)}: the family tables have {len(have)} lines, matrix.json "
            f"renders {len(want)}; run python3 scripts/check_readme_claims.py --fix"
        ]
    return []


def fix_class_tables(matrix, pages):
    """(page, text): the page holding the generated block and its text with only the block
    re-rendered; None when the markers are missing, out of order or on two pages."""
    block = class_block(pages)
    if block is None:
        return None
    page, start, end = block
    text, offset = pages.texts[page], pages.starts[page]
    rendered = render_class_tables(matrix, link_base(pages.names[page]))
    return pages.names[page], text[:start - offset] + rendered + text[end - offset:]


def lines_naming(lines, naming):
    """The README with every line blanked that does not name DVAA, so a match offset still
    converts to its README line number. `lines` holds each README line as `classified`
    returns it, and `naming` whether `names` finds DVAA on it."""
    return "\n".join(line if named else "" for (line, _, _), named in zip(lines, naming))


def span_lines(lines):
    """For each README line, as `classified` returns it, whether code spans are read on it:
    not on the lines after one on which code spans are not read or stop being read, or that
    holds a run of backticks no run closes, up to a blank line, one that is empty or holds
    only spaces and tabs as written. A code span, HTML or link span still open at the end of
    such a line could close on a later line of its paragraph. A line that carries a
    character `hiding_kind` names reads no code span, which `names` sees to, and so leaves
    the lines after it with none read too. Each line is read with no link label removed,
    which leaves code spans unread wherever removing any of the labels the page defines
    would."""
    reads, open_ = [], False
    for line, stripped, hidden in lines:
        if not line.strip(" \t"):
            open_ = False
        reads.append(not open_)
        if not open_:
            open_ = step_one(stripped, spans=not hidden)[1]
    return reads


def page_labels(pages, lines):
    """For each README line, as `classified` returns it, (labels, unsure): the link labels
    that the page holding it defines (`defined_labels`), and those of them that it defines
    only in definition-like texts CommonMark may not read as definitions (`unsure_labels`),
    each read from that page's lines with the characters `hiding_kind` names removed: a
    link reference definition holds on its own page only, as each page is a document of
    its own."""
    labels = []
    starts = [first - 1 for first in pages.first_lines] + [len(lines)]
    for start, end in zip(starts, starts[1:]):
        text = "\n".join(stripped for _, stripped, _ in lines[start:end])
        labels.extend([(defined_labels(text), unsure_labels(text))] * (end - start))
    return labels or [(frozenset(), frozenset())] * len(lines)


def reference_text(reference):
    """The characters that `reference`, a character reference as `REFERENCE` or
    `HTML_BLOCK_REFERENCE` matches one, stands for, as html.unescape gives them. A numeric
    reference is read with its leading zeros dropped, and one with more digits left than
    U+10FFFF has, seven decimal or six hexadecimal, stands for U+FFFD, as html.unescape gives
    for a number past U+10FFFF: html.unescape reads the digits with int, which by default
    refuses a decimal string of more than 4,300 digits, and `HTML_BLOCK_REFERENCE` matches a
    reference of any length."""
    if not reference.startswith("&#"):
        return html.unescape(reference)
    hexadecimal = reference[2:3] in ("x", "X")
    digits = reference[3 if hexadecimal else 2:].rstrip(";").lstrip("0") or "0"
    if len(digits) > (6 if hexadecimal else 7):
        return "\N{REPLACEMENT CHARACTER}"
    return html.unescape(f"&#{'x' if hexadecimal else ''}{digits};")


def decoded(reference):
    """A character reference match as the characters it stands for (`reference_text`), less
    those `hiding_kind` names: "&#8203;" stands for U+200B, which shows nothing."""
    return "".join(c for c in reference_text(reference.group()) if not hiding_kind(c))


def nfkc(text):
    """`text` brought to NFKC, as unicodedata.normalize gives it, in O(n log n) time.
    unicodedata.normalize puts each run of characters with a nonzero canonical combining
    class in order by moving one character at a time, which takes quadratic time on a long
    run out of order: U+0301 U+0316 repeated to 100,000 characters took about 2 s. Here
    each character is decomposed alone, each such run is put in order by a stable sort on
    the combining class, and unicodedata.normalize composes the text, which is then already
    in order. ASCII text is its own NFKC."""
    if text.isascii():
        return text
    decomposed = "".join(unicodedata.normalize("NFKD", c) for c in text)
    ordered = []
    run = []
    for c in decomposed:
        if unicodedata.combining(c):
            run.append(c)
            continue
        ordered.extend(sorted(run, key=unicodedata.combining))
        run.clear()
        ordered.append(c)
    ordered.extend(sorted(run, key=unicodedata.combining))
    return unicodedata.normalize("NFKC", "".join(ordered))


def unclosed(found):
    """Whether `found`, HTML `RAW_HTML` matches, is a comment, processing instruction, CDATA
    section or declaration that runs to the end of the line, or of the part of the line
    `step_one` matches it in, because no close follows its opening there. "<!-->" ends in
    "-->", but no close follows its opening "<!--"."""
    for opening, close in HTML_CLOSES:
        if found.startswith(opening):
            return not (found.endswith(close) and len(found) >= len(opening) + len(close))
    return False


def label_end(text, start):
    """The offset just past the link label that opens with the "[" at text[start], or None
    where none does. As CommonMark bounds a link label, it runs to the first "]" that no
    backslash escapes, with no "[" that no backslash escapes before that "]"; a backslash
    escapes the ASCII punctuation character directly after it. CommonMark's limit of 999
    characters is not applied. No code span, HTML or character reference is read inside
    it."""
    if text[start:start + 1] != "[":
        return None
    i = start + 1
    while i < len(text):
        c = text[i]
        if c == "\\" and text[i + 1:i + 2] in PUNCTUATION:
            i += 2
        elif c == "[":
            return None
        elif c == "]":
            return i + 1
        else:
            i += 1
    return None


def label_key(label):
    """Link label `label`, the text between its brackets, as two labels are compared: after
    Unicode case folding, with white space at either end removed and each run of white space
    inside read as one space, as CommonMark compares them. A blank label, empty or of white
    space only, gives "". `BREAK` is dropped, so a label reads alike in the line `detached`
    gives."""
    return " ".join(label.replace(BREAK, "").casefold().split())


def definitions(text):
    """(start, key) for each definition-like text page `text` holds: each label, as
    `label_end` reads one, that a "[" no backslash escapes opens at offset `start` and ":"
    directly follows, `key` being the label as `label_key` gives it, such as "dvaa" in
    "[DVAA]: https://example.org". A blank label defines nothing. A label that runs over a
    line break is read as `continued_labels` gives it, each line after its first without
    the markers of the block quotes and list items of its first line that the line holds,
    as CommonMark reads a paragraph's later lines: "> [x" followed by "> d]: x" defines
    "x d", not "x > d". Each "[" scans only up to the first "[" or "]" after it that no
    backslash escapes, and a label found is passed over whole, so a page is read in linear
    time."""
    found = []
    broken = []
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\" and text[i + 1:i + 2] in PUNCTUATION:
            i += 2
            continue
        if c == "[":
            end = label_end(text, i)
            if end is not None:
                if text[end:end + 1] == ":":
                    found.append((i, end))
                    if text.find("\n", i, end) >= 0:
                        broken.append((i, end))
                i = end
                continue
        i += 1
    labels = continued_labels(text, broken) if broken else {}
    for start, end in found:
        key = label_key(labels.get(start, text[start + 1:end - 1]))
        if key:
            yield start, key


def defined_labels(text):
    """The link labels page `text` defines, each as `label_key` gives it: the label of each
    definition-like text `definitions` finds, such as "dvaa" in
    "[DVAA]: https://example.org". A definition-like text that CommonMark does not read as
    one, such as one in a fenced code block, is counted too, which `names` allows for by
    also reading each line with the removals `label_removals` gives."""
    return frozenset(key for _, key in definitions(text))


def tab_offset(line, column):
    """The offset in `line` of the character that `line` with each tab read as the spaces up
    to the next column that is a multiple of four holds at `column`, where that character
    is not one of those spaces."""
    offset = width = 0
    while width < column:
        width = (width // 4 + 1) * 4 if line[offset] == "\t" else width + 1
        offset += 1
    return offset


def page_lines(text):
    """(start, raw, containers) for each line of page `text`: the offset in `text` the line
    starts at; the line as written; and the block quotes and list items open after it,
    outermost first, None for a block quote and for a list item the columns from where its
    marker's line starts inside its parent to its text, the list being the one this
    reading keeps, to be copied by a caller that keeps it past the line. Each tab is read
    as the spaces up to the next column that is a multiple of four, as CommonMark reads a
    tab there.

    Going down the page, a line holds each open block quote whose ">" it has, after at
    most three spaces (`QUOTE_MARKER`), and each open list item it is indented to the text
    of, or is blank after the markers before it; the others close, with the block quotes,
    list items and fenced code block they hold, and a list item opened on a line holding
    nothing after its marker also closes at a blank line after it. Unless a fenced code
    block is open, the line then opens, from where those markers end, a block quote at each
    ">" and a list item at each `LIST_MARKER` with a space or the end of the line after it,
    until other text, or a thematic break: three or more "*", or three or more "-", with
    nothing else but spaces after at most three spaces, which opens no list item. A list
    item's text starts after the spaces after its marker where one to four do and text
    follows them, and one column after the marker otherwise. A fenced code block runs from
    a line that `FENCE` opens where those markers end to the first later line that holds
    its block quotes and list items and that `FENCE` closes where their markers end, or to
    the first line that closes one of them, or to the end of the page.

    No paragraph and no HTML block is read here; `definition_starts` reads both. Each line
    is read once, and a line blank after the markers it holds passes over the list items
    it holds up to the next block quote in one step, found by bisection, rather than one
    item at a time."""
    # The open block quotes and list items, outermost first: None for a block quote, and
    # for a list item the columns from where its marker's line starts inside its parent to
    # its text, by which each line it holds is indented there.
    containers = []
    quotes = []  # the indexes in `containers` of the block quotes
    fence = None  # the run that opened the open fenced code block, and how many hold it
    blank_item = False  # the innermost container is a list item whose only line is blank
    offset = 0
    for raw in text.split("\n"):
        start, offset = offset, offset + len(raw) + 1
        line = raw.expandtabs(4)
        end = len(line.rstrip(" "))
        pos = held = 0
        text_at = SPACES.match(line).end()
        while held < len(containers):
            if text_at >= end:
                later = bisect.bisect_left(quotes, held)
                held = quotes[later] if later < len(quotes) else len(containers)
                break
            if containers[held] is None:
                found = QUOTE_MARKER.match(line, pos)
                if not found:
                    break
                pos = found.end()
                text_at = SPACES.match(line, pos).end()
            elif text_at - pos >= containers[held]:
                pos += containers[held]
            else:
                break
            held += 1
        was_blank_item, blank_item = blank_item, False
        if held < len(containers):
            del containers[held:]
            del quotes[bisect.bisect_left(quotes, held):]
            if fence and fence[1] > held:
                fence = None
        elif was_blank_item and text_at >= end:
            containers.pop()
        if fence:
            found = FENCE.match(line, pos)
            if (found and found.group(1)[0] == fence[0][0]
                    and len(found.group(1)) >= len(fence[0])
                    and not found.group(2).strip(" ")):
                fence = None
            yield start, raw, containers
            continue
        # A thematic break runs to the end of the line, so it can only start where the
        # rest of the line is its character and spaces: from `tail` on.
        last = line[end - 1:end]
        tail = len(line[:end].rstrip(last + " ")) if last in ("*", "-") else end
        while text_at < end and not (text_at - pos <= 3 and text_at >= tail
                                     and line.count(last, text_at, end) >= 3):
            found = QUOTE_MARKER.match(line, pos)
            if found:
                quotes.append(len(containers))
                containers.append(None)
                pos = found.end()
            else:
                found = LIST_MARKER.match(line, pos)
                if not found or not (found.group(1) or found.end() >= end):
                    break
                blank_item = found.end() >= end
                column = found.end()
                if blank_item or len(found.group(1)) > 4:
                    column = found.start(1) + 1
                containers.append(column - pos)
                pos = column
            text_at = SPACES.match(line, pos).end()
        if text_at < end and text_at - pos <= 3:
            found = FENCE.match(line, pos)
            if found and not (found.group(1)[0] == "`" and "`" in found.group(2)):
                fence = (found.group(1), len(containers))
        yield start, raw, containers


def continued(raw, held):
    """Line `raw` from where the markers end of those of the block quotes and list items
    `held`, as `page_lines` gives them, that it holds, outermost first up to the first it
    does not hold: a block quote where it has a `QUOTE_MARKER`, a list item where it is
    indented to the item's text. So CommonMark reads a later line of a paragraph that
    stands in `held`, also one that leaves out the markers of the inner ones, which
    continues the paragraph all the same. A tab that a marker or an indent ends inside is
    left out whole. Each of `held` that the line holds takes a column or more of it, so the
    line is read in linear time."""
    line = raw.expandtabs(4)
    end = len(line.rstrip(" "))
    pos = 0
    text_at = SPACES.match(line).end()
    for width in held:
        if text_at >= end:
            break
        if width is None:
            found = QUOTE_MARKER.match(line, pos)
            if not found:
                break
            pos = found.end()
            text_at = SPACES.match(line, pos).end()
        elif text_at - pos >= width:
            pos += width
        else:
            break
    return raw[tab_offset(raw, pos):]


def continued_labels(text, spans):
    """{start: label} for each (start, end) of `spans`, the offsets in page `text` of the
    "[" and just past the "]" of a link label that runs over a line break, in page order:
    the text between the brackets with each line after the first read as `continued` gives
    it for the block quotes and list items open after the label's first line. So
    "> [x" followed by "> d]: x" gives "x" and "d" on two lines, as do "> - [x" followed
    by ">   d]: x" and "> > [x" followed by "> d]: x", while "[x" followed by "> d]: x",
    where no block quote holds the first line, keeps the ">", and so does a ">" after four
    spaces or more, which CommonMark reads as text. A marker holds no bracket, so the
    label ends where it did. No paragraph is read: after "> [a]: x", the label of "[x"
    followed by "> d]: x" keeps the ">", though CommonMark continues the block quote's
    paragraph with "[x" and reads the label "x d". The page is read once, and the open
    block quotes and list items are copied only at a line holding the "[" of a span, each
    of which takes a column or more of that line."""
    labels = {}
    spans = iter(spans)
    span = next(spans, None)
    held = parts = None
    for start, raw, containers in page_lines(text):
        if span is None:
            break
        line_end = start + len(raw)
        if parts is not None:
            rest_at = line_end - len(continued(raw, held))
            if span[1] - 1 > line_end:
                parts.append(text[rest_at:line_end])
                continue
            parts.append(text[rest_at:span[1] - 1])
            labels[span[0]] = "\n".join(parts)
            span, parts = next(spans, None), None
        if span is not None and span[0] < line_end:
            held, parts = tuple(containers), [text[span[0] + 1:line_end]]
    return labels


def html_block_at(line, pos, in_paragraph):
    """What ends the HTML block that `line` opens at `pos`, where the markers of the block
    quotes and list items that hold it end, as a 1-tuple of the pattern of `HTML_BLOCKS`, or
    of None for a blank line; None where it opens none. `in_paragraph` is whether the line
    before it leaves a paragraph open, where the last kind opens none."""
    if "<" not in line[pos:pos + 4]:
        return None
    for opening, close in HTML_BLOCKS[:-1] if in_paragraph else HTML_BLOCKS:
        if opening.match(line, pos):
            return (close,)
    return None


def leading_definitions(paragraph):
    """(starts, rest) for the lines of a paragraph, each (offset, text): the offset of each
    line that starts a link reference definition with only such definitions before it in the
    paragraph, and of the first line after them where it starts with "[", whatever follows
    its label; and the lines after those definitions."""
    text = "\n".join(line for _, line in paragraph)
    starts, at, number = [], 0, 0
    while text[at:at + 1] == "[":
        starts.append(paragraph[number][0])
        end = label_end(text, at)
        found = (end is not None and label_key(text[at + 1:end - 1])
                 and DEFINITION_REST.match(text, end))
        if not found:
            break
        number += text.count("\n", at, found.end())
        at = found.end()
        if at == len(text):
            return starts, []
    return starts, paragraph[number:]


def definition_starts(text):
    """The offsets in page `text` of each "[" that stands on a definition line: one that
    starts a line, or the text of the block quotes and list items that hold the line, after
    at most three spaces, outside a fenced code block and an HTML block, where the line
    continues no paragraph that holds other text than definitions before it, each tab read
    as the spaces up to the next column that is a multiple of four, as CommonMark reads a
    tab there.

    Going down the page, a line holds each open block quote whose ">" it has, after at
    most three spaces (`QUOTE_MARKER`), and each open list item it is indented to the text
    of, or is blank after the markers before it; the others close, with the block quotes,
    list items, paragraph, fenced code block and HTML block they hold, and a list item
    opened on a line holding nothing after its marker also closes at a blank line after it.
    Unless a fenced code block or an HTML block is open, the line then opens, from where
    those markers end, a block quote at each ">" and a list item at each `LIST_MARKER` with
    a space or the end of the line after it, until other text, or a thematic break: three
    or more "*", "-" or "_", with nothing else but spaces after at most three spaces, which
    opens no list item. A list item's text starts after the spaces after its marker where
    one to four do and text follows them, and one column after the marker otherwise, so
    "-     [t]: x" stands on no definition line, as CommonMark reads it as code. A fenced
    code block runs from a line that `FENCE` opens where those markers end to the first
    later line that holds its block quotes and list items and that `FENCE` closes where
    their markers end, or to the first line that closes one of them, or to the end of the
    page; and an HTML block from a line that `HTML_BLOCKS` opens there to the first line
    that holds what ends it, that line itself included, or to a blank line, or as far as a
    fenced code block no line closes does.

    Any other text after at most three spaces opens a paragraph, but for a thematic break
    and an `ATX_HEADING`. A line that is not blank continues it, however far indented, also
    where it does not hold each block quote and list item the paragraph stands in, which
    then stay open, unless it opens a block quote, a list item, a fenced code block or an
    HTML block, or is a thematic break or an `ATX_HEADING`. Where it holds each of them, a
    list item with no text after its marker, or with a number other than 1, does not open
    there, and a `SETEXT_UNDERLINE` ends the paragraph as a heading unless definitions are
    all it holds. `leading_definitions` reads which lines of a paragraph are definition
    lines.

    Each line is read once, and a line blank after the markers it holds passes over the list
    items it holds up to the next block quote in one step, found by bisection, rather than
    one item at a time."""
    starts = set()
    # The open block quotes and list items, outermost first: None for a block quote, and
    # for a list item the columns from where its marker's line starts inside its parent to
    # its text, by which each line it holds is indented there.
    containers = []
    quotes = []  # the indexes in `containers` of the block quotes
    fence = None  # the run that opened the open fenced code block, and how many hold it
    html_block = None  # what ends the open HTML block, and how many hold it
    # The lines of the open paragraph, each as the offset of its "[" where it starts with
    # one after at most three spaces, None otherwise, and its text; empty where none is open.
    paragraph = []
    blank_item = False  # the innermost container is a list item whose only line is blank
    offset = 0

    # Each of these reads the line the loop below is at, from `pos` or `text_at` on.
    def thematic_break():
        return (text_at < end and text_at - pos <= 3 and text_at >= tail
                and line.count(last, text_at, end) >= 3)

    def list_marker():
        found = LIST_MARKER.match(line, pos)
        return found if found and (found.group(1) or found.end() >= end) else None

    def fence_run():
        found = FENCE.match(line, pos)
        if found and not (found.group(1)[0] == "`" and "`" in found.group(2)):
            return found.group(1)
        return None

    def continues_paragraph():
        if (QUOTE_MARKER.match(line, pos) or ATX_HEADING.match(line, pos) or fence_run()
                or html_block_at(line, pos, True) or thematic_break()):
            return False
        found = list_marker()
        if not found:
            return True
        number = found.group().strip(" ")[:-1]
        return held == len(containers) and (found.end() >= end or int(number or 1) != 1)

    def add_text():
        starts_label = line[text_at] == "[" and text_at - pos <= 3
        paragraph.append((start + tab_offset(raw, text_at) if starts_label else None,
                          line[text_at:end]))

    def end_paragraph():
        found, rest = leading_definitions(paragraph)
        starts.update(found)
        paragraph.clear()
        return rest

    for raw in text.split("\n"):
        start, offset = offset, offset + len(raw) + 1
        line = raw.expandtabs(4)
        end = len(line.rstrip(" "))
        pos = held = 0
        text_at = SPACES.match(line).end()
        while held < len(containers):
            if text_at >= end:
                later = bisect.bisect_left(quotes, held)
                held = quotes[later] if later < len(quotes) else len(containers)
                break
            if containers[held] is None:
                found = QUOTE_MARKER.match(line, pos)
                if not found:
                    break
                pos = found.end()
                text_at = SPACES.match(line, pos).end()
            elif text_at - pos >= containers[held]:
                pos += containers[held]
            else:
                break
            held += 1
        # A thematic break runs to the end of the line, so it can only start where the
        # rest of the line is its character and spaces: from `tail` on.
        last = line[end - 1:end]
        tail = len(line[:end].rstrip(last + " ")) if last in ("*", "-", "_") else end
        if paragraph:
            if text_at >= end:
                end_paragraph()
            else:
                if held == len(containers) and SETEXT_UNDERLINE.match(line, pos):
                    if end_paragraph():
                        continue
                    # Definitions were all it held, so the line is a thematic break, or the
                    # first text of what is left of the paragraph.
                    if not thematic_break():
                        add_text()
                        continue
                elif continues_paragraph():
                    add_text()
                    continue
                else:
                    end_paragraph()
        was_blank_item, blank_item = blank_item, False
        if held < len(containers):
            del containers[held:]
            del quotes[bisect.bisect_left(quotes, held):]
            if fence and fence[1] > held:
                fence = None
            if html_block and html_block[1] > held:
                html_block = None
        elif was_blank_item and text_at >= end:
            containers.pop()
        if fence:
            found = FENCE.match(line, pos)
            if (found and found.group(1)[0] == fence[0][0]
                    and len(found.group(1)) >= len(fence[0])
                    and not found.group(2).strip(" ")):
                fence = None
            continue
        if html_block:
            close = html_block[0]
            if close.search(line, pos) if close else text_at >= end:
                html_block = None
            continue
        while text_at < end and not thematic_break():
            found = QUOTE_MARKER.match(line, pos)
            if found:
                quotes.append(len(containers))
                containers.append(None)
                pos = found.end()
            else:
                found = list_marker()
                if not found:
                    break
                blank_item = found.end() >= end
                column = found.end()
                if blank_item or len(found.group(1)) > 4:
                    column = found.start(1) + 1
                containers.append(column - pos)
                pos = column
            text_at = SPACES.match(line, pos).end()
        if (text_at >= end or text_at - pos > 3 or thematic_break()
                or ATX_HEADING.match(line, pos)):
            continue
        run, opened = fence_run(), html_block_at(line, pos, False)
        if run:
            fence = (run, len(containers))
        elif opened:
            if not (opened[0] and opened[0].search(line, pos)):
                html_block = (opened[0], len(containers))
        else:
            add_text()
    end_paragraph()
    return starts


def unsure_labels(text):
    """The labels page `text` defines (`defined_labels`) only in definition-like texts that
    CommonMark may not read as definitions: those whose "[" stands on no definition line
    (`definition_starts`), as in "`[t]: x`", in "[t]: x" after four spaces or a tab, in
    "[t]: x" on a line in a fenced code block or an HTML block, or directly after a line of
    text, and in ">     [t]: x", while "[t]: x" stands on one as a line of its own, and so
    does it in "- [t]: x", "1. [t]: x" and "> [t]: x".
    `definitions` reads the page in linear time."""
    starts = definition_starts(text)
    sure, keys = set(), set()
    for start, key in definitions(text):
        (sure if start in starts else keys).add(key)
    return frozenset(keys - sure)


def label_removals(stripped, labels, unsure=frozenset()):
    """The `labels` arguments `names` reads line `stripped` with, `labels` being the labels
    the page holding it defines (`defined_labels`) and `unsure` those of them it defines
    only in definition-like texts CommonMark may not read as definitions (`unsure_labels`):
    `labels`, then None, which removes no label, and, where two to `MIXED_LABELS` of those
    labels stand directly after a "]" on the line, each other set of them that holds at
    least one, so that every mix of them removed and kept is read. `defined_labels` also
    counts a text that only looks like a definition, so of two labels on a line CommonMark
    can remove one and keep the other: on a page that defines t, with DV only in a fenced
    code block, "[x][DV](u)[A][t]A" shows "[x]DVAA", and of these readings only the one
    that removes t alone names DVAA there. A line holding more such labels is read with all
    of them removed and with none and, where one to `MIXED_LABELS` of them are in `unsure`,
    with each other mix of those removed and kept and the others removed: on a page that
    defines t, a and b, with DV only in a fenced code block, "[x][DV](u)[A][t]A [y][a] [z][b]"
    shows "[x]DVAA y z", which the reading that removes t, a and b names. Each reading
    reads the whole line, and k labels have 2 to the power k mixes. Each "[" after a "]"
    scans its label only up to the first "[" or "]" after it that no backslash escapes, as
    `label_end` does."""
    keys = {}
    i = stripped.find("][")
    while i >= 0:
        end = label_end(stripped, i + 1)
        if end is not None:
            key = label_key(stripped[i + 2:end - 1])
            if key in labels:
                keys[key] = None
        i = stripped.find("][", i + 1)
    removals = [labels, None]
    if 1 < len(keys) <= MIXED_LABELS:
        for size in range(1, len(keys)):
            removals.extend(map(frozenset, itertools.combinations(keys, size)))
    elif len(keys) > MIXED_LABELS:
        mixed = [key for key in keys if key in unsure]
        if len(mixed) <= MIXED_LABELS:
            removed = frozenset(key for key in keys if key not in unsure)
            for size in range(len(mixed)):
                removals.extend(removed.union(chosen)
                                for chosen in itertools.combinations(mixed, size))
    return removals


def step_one(stripped, raw_html=RAW_HTML, spans=True, labels=None, references=None,
             hide_elements=False):
    """(text, open): `stripped` after the first step the module description states. Its HTML
    is removed as `raw_html` matches it, `RAW_HTML` unless another is given; the character
    each backslash escapes and the text of each code span are kept as text, written in the
    `AS_TEXT` forms, and the backslash and the backticks around the code span removed; a
    backtick in no code span is left for the second step to remove. With `references`,
    `HTML_BLOCK_REFERENCE` in the HTML block reading, each character reference it matches
    at an "&" this step reaches, where it stands as written, is decoded here, and what it
    stands for, less the characters `hiding_kind` names, is kept as text, so no removal
    after it can run its digits on: "&#x30<b>D" reads "0D". Code spans are read
    until the first place where a backtick after it could be read another way, the places
    the module description lists, which `RAW_HTML` decides whichever HTML `raw_html`
    removes; with `spans` false none is read. A "]" directly followed by a link label, as
    `label_end` reads one, is removed with the label, which is not read further, where the
    label is blank or its `label_key` is in `labels`, the labels the page holding the line
    defines; with `labels` None no label is removed. `open` is whether the lines after this
    one, up to a blank line, read no code span: whether code spans were not read here or
    stopped being read, or a run of backticks here found no closing run. A removed label is
    passed over, so neither the "]" that closes it nor a backtick, "<" or backslash in it
    stops code spans being read, while the "]" before a label holding one of the last three
    has already stopped them: `open` is never true with `labels` where it is false with
    `labels` None, the reading `span_lines` takes. With `hide_elements` true, the text of
    each element in `HIDDEN_ELEMENTS` is removed too, from the start tag that opens it while
    none is open to the end of the end tag that closes it, or to the end of the line where
    none does, each tag named as `TAG_START` reads the HTML `raw_html` matches, to the first
    tab, line feed, form feed, space, "/" or ">" whatever `raw_html` is, as `HTML_BLOCK_HTML`
    and a browser end a tag name: a start tag opens such an element unless one in
    `RAW_TEXT_ELEMENTS` is open, and an end tag closes the element opened last where it has
    that element's name. While an element in `RAW_TEXT_ELEMENTS` is open, a comment,
    processing instruction, CDATA section or declaration, which every `raw_html` matches as
    `RAW_HTML` does, is matched with `RAW_HTML` with the line ending at the first "</" after
    its opening that `RAW_TEXT_END` finds for that element, so where it does not close before
    that "</" it runs to it, and the line is read on from there: "DV<style><!--</style>AA-->"
    reads "DVAA-->". Code spans stop being read where it is so cut short, as at one that runs
    to the end of the line. While the element opened last is a template, which holds HTML and
    no raw text, such HTML that no close follows on the line is read as text, as CommonMark
    shows it where none follows on a later line either: its "<" is kept, going with the
    text of the element, and the line is read on from the character after it, so
    "DV<template><!--</template>AA" reads "DVAA", and code spans stop being read there too.
    On a line holding no "<!" or "<?", removing the text of an
    element passes over no place on the line, so `open`, and the places `raw_html` is asked
    to match at, are the same whether or not `hide_elements` is true.

    Each closing run is looked up in the runs of its length, in order, past the ones already
    passed, a "<" that starts no HTML looks for the first ">" after it once for all the "<"
    before that ">", and a link label is scanned only up to the first "[" or "]" after its
    "[" that no backslash escapes, where the next one can start; the "</" `RAW_TEXT_END` finds
    for an element is looked for again only once the line is read past it, and a comment,
    processing instruction, CDATA section or declaration read up to it is matched no further;
    an opening that no close follows is looked for a close once in the templates of a line,
    as none follows a later one of its kind either; the text of an element is removed once,
    when the element that opened while none was open closes or the line ends: a line is read in linear time."""
    runs = {}
    for run in BACKTICKS.finditer(stripped):
        runs.setdefault(len(run.group()), []).append(run.start())
    passed = dict.fromkeys(runs, 0)
    out = []
    reading, unmatched = spans, False
    # The first ">" after the last "<" that starts no HTML, when no character in
    # HTML_UNSURE stands before it; a later "<" before it needs no new look.
    clear_to = -1
    # The elements in HIDDEN_ELEMENTS open here, the one opened last at the end, and the
    # length `out` had where the first of them opened.
    elements, hidden_from = [], 0
    # For each element of RAW_TEXT_ELEMENTS, where the first "</" that RAW_TEXT_END finds for
    # it, at or after the place it was last looked for from, stands, or n where none does: it
    # is looked for again only once the line is read past it.
    raw_text_ends = {}
    # The openings in HTML_CLOSES that no close follows from some place read in a template
    # on: none follows a later one either, so each is read as text with no new look.
    text_openings = set()
    i, n = 0, len(stripped)
    while i < n:
        c = stripped[i]
        if c == "<":
            # Where the line is read as ending for the HTML that starts here: at the first end
            # tag after it of the style or script element open here, where a comment,
            # processing instruction, CDATA section or declaration starts, and at its end
            # anywhere else.
            stop = n
            if (elements and elements[-1] in RAW_TEXT_ELEMENTS
                    and stripped.startswith(("<!", "<?"), i)):
                stop = raw_text_ends.get(elements[-1], -1)
                if stop < i:
                    ahead = RAW_TEXT_END[elements[-1]].search(stripped, i)
                    stop = raw_text_ends[elements[-1]] = ahead.start() if ahead else n
            # The opening in HTML_CLOSES that stands here in a template, else None.
            opening = None
            if elements and elements[-1] not in RAW_TEXT_ELEMENTS:
                opening = next((o for o, _ in HTML_CLOSES if stripped.startswith(o, i)), None)
                if opening in text_openings:
                    out.append(c)
                    i += 1
                    continue
            if reading:
                found = RAW_HTML.match(stripped, i, stop)
                if found:
                    reading = not (unclosed(found.group())
                                   or any(h in HTML_UNSURE for h in found.group()))
                elif stripped[i + 1:i + 2] not in ("", " ", "\t") and stripped[i + 1].isascii():
                    if clear_to < i:
                        end = stripped.find(">", i + 1)
                        if end < 0 or any(h in HTML_UNSURE for h in stripped[i + 1:end]):
                            reading = False
                        clear_to = end
            # Every raw_html matches a comment, processing instruction, CDATA section or
            # declaration as RAW_HTML does.
            found = (raw_html.match(stripped, i) if stop == n
                     else RAW_HTML.match(stripped, i, stop))
            if found and opening and unclosed(found.group()):
                text_openings.add(opening)
                out.append(c)
                i += 1
                continue
            if found:
                tag = TAG_START.match(found.group()) if hide_elements else None
                if tag and tag.group(2).isascii():
                    name = tag.group(2).lower()
                    if tag.group(1):
                        if elements and elements[-1] == name:
                            elements.pop()
                            if not elements:
                                del out[hidden_from:]
                    elif name in HIDDEN_ELEMENTS and not (
                            elements and elements[-1] in RAW_TEXT_ELEMENTS):
                        if not elements:
                            hidden_from = len(out)
                        elements.append(name)
                i = found.end()
                continue
        elif c == "\\" and stripped[i + 1:i + 2] in PUNCTUATION:
            out.append(stripped[i + 1].translate(AS_TEXT))
            i += 2
            continue
        elif c == "`":
            end = i + 1
            while end < n and stripped[end] == "`":
                end += 1
            if reading:
                starts = runs.get(end - i, [])
                k = passed.get(end - i, 0)
                while k < len(starts) and starts[k] < end:
                    k += 1
                if starts:
                    passed[end - i] = k
                if k == len(starts):
                    unmatched = True
                else:
                    text = stripped[end:starts[k]]
                    if any(s in SPAN_UNSURE for s in text):
                        reading = False
                    else:
                        if text[:1] == text[-1:] == " " and text.strip(" "):
                            text = text[1:-1]
                        out.append(text.translate(AS_TEXT))
                        i = starts[k] + end - i
                        continue
            out.append(stripped[i:end])
            i = end
            continue
        elif c == "]" and stripped[i + 1:i + 2] in ("(", "["):
            if reading:
                link = LINK_TARGET.match(stripped, i)
                if not link or any(u in LINK_UNSURE for u in link.group()):
                    reading = False
            end = None if labels is None else label_end(stripped, i + 1)
            if end is not None:
                key = label_key(stripped[i + 2:end - 1])
                if not key or key in labels:
                    i = end
                    continue
        elif c == "&" and references is not None:
            reference = references.match(stripped, i)
            if reference:
                out.append(decoded(reference).translate(AS_TEXT))
                i = reference.end()
                continue
        out.append(c)
        i += 1
    if elements:
        del out[hidden_from:]
    return "".join(out), not reading or unmatched


def later_steps(text, link_spans=True):
    """`text`, a line as `step_one` leaves it, after the second and third steps `name_form`
    states: each "](...)" span `PAREN_SPAN` matches removed, whether or not it makes a
    link, and none with `link_spans` false, then each "!" `IMAGE` matches, and the Markdown
    characters in `MARKUP`; then the character references decoded, less the characters
    `hiding_kind` names, and the text brought to NFKC with each character in `CONFUSABLES`
    read as the letters it resembles."""
    if link_spans:
        text = PAREN_SPAN.sub("", text)
    text = IMAGE.sub("", text).translate(MARKUP)
    text = REFERENCE.sub(decoded, text)
    return nfkc(text).translate(CONFUSABLES)


def name_form(stripped, raw_html=RAW_HTML, spans=True, labels=None, references=None,
              hide_elements=False, link_spans=True):
    """`stripped` as a name in it reads, by the three steps the module description states:
    `step_one`, which removes the raw HTML `raw_html` matches, `RAW_HTML` unless another is
    given, keeps as text the character each backslash escapes and the text of each code
    span, read unless `spans` is false, and removes each "]" directly followed by a link
    label that is blank or in `labels`, the labels the page holding the line defines, with
    that label, and none with `labels` None, and with `hide_elements` true the text of each
    style, script and template element, and with `references`, `HTML_BLOCK_REFERENCE`
    in the HTML block reading, decodes each numeric character reference it matches where it
    stands as written and keeps what it stands for as text; then, by `later_steps`, each
    "](...)" span `PAREN_SPAN` matches removed, whether or not it makes a link, and none
    with `link_spans` false, as in the reading that keeps every such span, then each "!"
    `IMAGE` matches, and the Markdown characters in `MARKUP`; then the character references
    decoded, less the characters `hiding_kind` names, and the text brought to NFKC, which
    brings back what the first step kept as text, with each character in `CONFUSABLES` read
    as the letters it resembles. The HTML is removed before the "](...)" spans, as HTML can
    start inside a link destination or title and end after the ")" that closes them, while
    a link label is read as written, as CommonMark reads one; and the markup is removed
    before the references are decoded, as a reference to "*" shows a star, while a
    reference decoded in the first step is kept as text, which shows a star too."""
    text = step_one(stripped, raw_html, spans, labels, references, hide_elements)[0]
    return later_steps(text, link_spans)


def holds(text, name):
    """Whether `text` holds `name` at some place where NFKC does not join the combining
    marks directly after it to its last letter. "DVAA" U+0301 does not hold DVAA, as NFKC
    gives "DVA" U+00C1, and neither does "DVAA" U+0332 U+0301, where NFKC joins U+0301 to
    the A past U+0332; "DVAA" U+0332 COMBINING LOW LINE, "DVAA" U+20DD and "DVAA" U+0301
    " DVAA" do. Only a character after `name` outside ASCII has its category looked up; no
    ASCII character is a mark."""
    start = text.find(name)
    while start >= 0:
        end = run = start + len(name)
        while run < len(text) and not text[run].isascii() and is_mark(ord(text[run])):
            run += 1
        if run == end or nfkc(name[-1] + text[end:run])[0] == name[-1]:
            return True
        start = text.find(name, start + 1)
    return False


def detached(stripped, references=None):
    """`stripped` with `BREAK` put before each combining mark that does not stand directly
    after a letter or another combining mark, and before each character reference to a
    combining mark, one `REFERENCE` matches or, with `references`, one that pattern matches
    first, as written. In "DV**AA**" U+20DD the mark stands after "*" and in "DVAA&#x20dd;"
    it is written as a reference, so each is put apart from the name, while in "DVAA" U+20DD
    it stays directly after it. With `HTML_BLOCK_REFERENCE`, "DVA&#65&#x301" puts U+0301
    apart too. A `BREAK` goes only before a mark or an "&", neither of which a reference
    reads on over, so each reference written before one reads as far as in `stripped`."""
    out = []
    i = 0
    while i < len(stripped):
        reference = None
        if stripped[i] == "&":
            reference = ((references.match(stripped, i) if references is not None else None)
                         or REFERENCE.match(stripped, i))
        piece = reference.group() if reference else stripped[i]
        shown = reference_text(piece)[:1] if reference else piece
        if i and not shown.isascii() and is_mark(ord(shown)):
            if reference or not unicodedata.category(stripped[i - 1]).startswith(("L", "M")):
                out.append(BREAK)
        out.append(piece)
        i += len(piece)
    return "".join(out)


def names(stripped, name, hiding=False, spans=True, labels=None, unsure=frozenset()):
    """Whether a line that is `stripped` once the characters `hiding_kind` names are
    removed names `name`: it `holds` `name` as it stands or in its `name_form`, read with
    `RAW_HTML` and, where a tag name is followed by white space other than a space or
    tab, with `SPACE_OR_TAB_HTML` too, and where a tag name is followed by a character
    other than an ASCII letter, digit, hyphen, tab, line feed, form feed, space, "/" or ">",
    or by a tab, line feed, form feed, space or "/" and then by a "<" before any ">", as a
    browser reads a tag in an HTML block too, with `HtmlBlockHtml`: "DV<x\\>AA",
    "D<D\\\\</b>VAA", "DV<x" U+00A0 "<y>AA", "DV<a <b>AA" and "D<a <b" U+00A0 "D<x\\>VAA"
    name DVAA; and where "/" or white space
    after a tag name is followed by a quote before any "<" or ">", with `QUOTED_HTML` too,
    which passes over a quoted attribute value whole: 'DV<b x="<">AA' and
    "DV<b title='>'>AA" name DVAA. Where "&" stands directly before "#", it is also read as
    a browser reads an HTML block, with `HtmlBlockHtml` and each numeric character reference
    `HTML_BLOCK_REFERENCE` matches decoded where it stands as written: "DVA&#65", "DVA&#x41"
    and "&#x30<b>D<x\\>VAA" name DVAA, the last as "0DVAA". Where a quote stands on the
    line, each of these two HTML block readings is also made with `HtmlBlockQuotedHtml` in
    place of `HtmlBlockHtml`, which passes over a quoted attribute value whole, as
    `QUOTED_HTML` does, after the tab, line feed, form feed, space or "/" that ends a tag
    name read as a browser reads one, and reads the tag on past any "<" to the first ">"
    that stands in no such value; the first of the two is also made where `QUOTED_HTML`
    is: 'DV<x\\ y=">">AA', 'DV<b x=">" <c>AA' and "DV<b x='>'>A&#65" name DVAA.
    Each name form removes a "]" directly followed by a link label that is blank or in
    `labels`, the labels the page holding the line defines, with that label; where a "]"
    stands directly before a "[", the line is also read with no label removed, as it is
    with `labels` None, and with the other removals `label_removals` gives, `unsure` being
    the labels the page defines only in definition-like texts CommonMark may not read as
    definitions (`unsure_labels`), in each of those readings, one `HtmlBlockHtml` serving
    every label reading: on a page that defines DV,
    "[x][DV](url)A<y\\>A <q\\" names DVAA only read with no label removed and as a browser
    reads "<y\\>" in an HTML block, after the reading that removes DV has held "<q\\", a tag
    that finds no ">". `defined_labels` also counts a text that
    only looks like a definition, so "[x][DV](url)AA", which shows "[x]DVAA" unless the page
    defines DV, names DVAA by the reading that removes no label even with DV in `labels`,
    "[x][DV](u)[A][t]A" names DVAA by the reading that removes t alone with dv and t in
    `labels`, "[x][DV](u)[A][t]A [y][a] [z][b]" by the reading that removes t, a and b with
    dv, t, a and b in `labels` and dv in `unsure`, while "[DV][dvaa]AA" names DVAA only
    with dvaa in `labels`. Where
    `HIDDEN_ELEMENT_START` finds a "<" and the name of a style, script or template element,
    each of those readings is also made with the text of each such element removed,
    `name_form` with `hide_elements` true, the one `HtmlBlockHtml` serving those readings
    too: "DV<style>x</style>AA" names DVAA, as a browser shows no text of a style element.
    Each of those readings whose first step leaves a "](...)" span `PAREN_SPAN` matches is
    also made with every such span kept, `name_form` with `link_spans` false, as CommonMark
    shows the "]" and the "(" as text where no "[" before them opens a link that the "]"
    closes: "x](DV**AA**)" and "x](DV<style>x</style>AA)", each shown as "x](DVAA)", name
    DVAA, while each reading that removes the span reads "x".
    The name form reads no code span with `spans` false, as `span_lines` gives for a line
    after one that can leave a code span, HTML or a link span open, nor with `hiding` true.
    Where a name form holds `name` only with combining marks directly after it that NFKC
    joins to its last letter, or only once its letters are decomposed, the name form of the
    line `detached` is read too, so a mark counts only where it is written as itself
    directly after a letter or another mark: "DVAA" U+0301 does not name DVAA, while
    "DV**AA**" U+0301 and
    "DV**AA&#x301;**" do, and "DVAA" U+0332, which NFKC leaves apart from the A, names DVAA.
    "DV" U+200B "AA", "DV&#8203;AA", "**DV**AA", "DV<!-- -->AA", "DVA" U+0410 and the
    fullwidth letters each name DVAA; "DVAA" U+0301 does not. On a line that carried such a
    character, `hiding` true, a combining mark after `name` does not keep the line from
    naming it: removing the character can put a mark directly after the name, so "DVAA"
    U+200B U+0301 names DVAA."""
    def found(text):
        return name in text if hiding else holds(text, name)

    if found(stripped):
        return True
    spans = spans and not hiding
    readings = [(RAW_HTML, None)]
    if OTHER_SPACE_AFTER_TAG_NAME.search(stripped):
        readings.append((SPACE_OR_TAB_HTML, None))
    # One instance reads the line in both HTML block readings, with each removal below and
    # its `detached` form: it gives what HTML_BLOCK_HTML gives in every reading, whichever
    # "<" a reading passes over.
    block_html = HtmlBlockHtml()
    # A browser reads a quoted attribute value in an HTML block together with the tag name,
    # the "<" after it and the numeric character references it reads there, so each HTML
    # block reading is also made with HtmlBlockQuotedHtml, which reads a line holding no
    # quote as HtmlBlockHtml does, and so is the reading that passes over quoted values:
    # there a "<" that stands in no quoted value can follow one, as in 'DV<b x=">" <c>AA',
    # where LESS_THAN_AFTER_TAG_NAME finds no "<" before the ">" in the value. On a line
    # that none of OTHER_CHARACTER_IN_TAG_NAME, LESS_THAN_AFTER_TAG_NAME and
    # QUOTE_AFTER_TAG_NAME matches, each tag name ends where a browser ends one, and the
    # first of "<", ">" and a quote after a tag name and a tab, line feed, form feed, space
    # or "/" is a ">" or none, so HtmlBlockQuotedHtml removes what QUOTED_HTML and RAW_HTML
    # do. One instance serves each such reading, as HtmlBlockHtml does.
    quoted = '"' in stripped or "'" in stripped
    block_quoted_html = HtmlBlockQuotedHtml()
    block = (OTHER_CHARACTER_IN_TAG_NAME.search(stripped)
             or LESS_THAN_AFTER_TAG_NAME.search(stripped))
    if block:
        readings.append((block_html, None))
    if QUOTE_AFTER_TAG_NAME.search(stripped):
        readings.append((QUOTED_HTML, None))
        readings.append((block_quoted_html, None))
    elif block and quoted:
        readings.append((block_quoted_html, None))
    # A numeric character reference stands as written only where "&" is directly followed
    # by "#", and on any other line the reading with HTML_BLOCK_REFERENCE reads the line as
    # the HTML block reading above does. That reading stays: it leaves a reference with no
    # ";" as written and decodes the others once the HTML is removed, as the first does, so
    # "&#x3DV<x\>AA" names DVAA there, where this one decodes "&#x3D".
    if "&#" in stripped:
        readings.append((block_html, HTML_BLOCK_REFERENCE))
        if quoted:
            readings.append((block_quoted_html, HTML_BLOCK_REFERENCE))
    # Only a "]" directly before a "[" can be removed with a label, so a line without one
    # reads alike either way.
    removals = ([None] if labels is None or "][" not in stripped
                else label_removals(stripped, labels, unsure))
    # Only a line holding a start tag of a style, script or template element has text of
    # one to remove, so a line without one reads alike either way.
    hides = [False, True] if HIDDEN_ELEMENT_START.search(stripped) else [False]
    for raw_html, references in readings:
        for removal in removals:
            for hide in hides:
                first = step_one(stripped, raw_html, spans, removal, references, hide)[0]
                # Only a "](...)" span the first step leaves can be kept, so a reading
                # whose first step leaves none reads alike either way; the first step is
                # taken once for both.
                for link_spans in [True, False] if PAREN_SPAN.search(first) else [True]:
                    form = later_steps(first, link_spans)
                    if found(form):
                        return True
                    decomposed = unicodedata.normalize("NFKD", form).translate(CONFUSABLES)
                    if name in decomposed and found(name_form(detached(stripped, references),
                                                              raw_html, spans, removal,
                                                              references, hide, link_spans)):
                        return True
    return False


def hiding_kind(c):
    """What `c` is when it fails a line that names DVAA, states a count or states the matrix
    version, else None: a character that can keep a wording from being read."""
    category = unicodedata.category(c)
    if category == "Cf":
        return "a format character"
    if category == "Cc" and c != "\t":
        return "a control character"
    if c in HANGUL_FILLERS:
        return "a Hangul filler"
    if c in IGNORABLE_MARKS:
        return "a default-ignorable combining mark"
    if c in UNASSIGNED_IGNORABLES:
        return "an unassigned default-ignorable code point"
    return None


def classified(line):
    """(line, stripped, hidden) for `line`: `stripped` is `line` with every character
    `hiding_kind` names removed, and `hidden` holds (column, character) for the first
    occurrence of each such character, the column counted in characters from 1. One
    lookup per character gives both; a repeat of a character already found is removed
    without another."""
    stripped = []
    hidden = []
    seen = set()
    for column, c in enumerate(line, 1):
        if c in seen:
            continue
        if hiding_kind(c):
            seen.add(c)
            hidden.append((column, c))
        else:
            stripped.append(c)
    return line, "".join(stripped), hidden


def empty(value):
    """A mapping field counts as absent when null, empty, or all-empty strings."""
    if value is None:
        return True
    if isinstance(value, str):
        return not value.strip()
    if isinstance(value, (list, tuple)):
        return all(empty(v) for v in value) if value else True
    return False


def percent(count, total):
    """`count` as a whole percentage of `total`, rounded half up."""
    return (200 * count + total) // (2 * total)


def release_month(changelog, version):
    """(month name, year) of the first release heading in `changelog` whose version is
    `version`, a version that differs only by trailing ".0" parts being the same (v1.2.0
    for 1.2); None when no heading releases it."""
    def plain(v):
        return re.sub(r"(?:\.0)+$", "", v)

    for m in RELEASE_HEADING.finditer(changelog):
        month = int(m.group(3))
        if plain(m.group(1)) == plain(version) and 1 <= month <= 12:
            return MONTHS[month - 1], m.group(2)
    return None


def read_matrix():
    """(matrix.json parsed, None), or (None, the reason it could not be read or parsed).

    The reasons are the ones scripts/validate_matrix.py gives for the same file: "no such
    file", "a directory, not a file", the system's reason for another OSError, its strerror,
    as in "Permission denied", the message of a ValueError, raised for a syntax error, an
    integer longer than Python's int string conversion limit and bytes that are not UTF-8,
    among others, and the message of the RecursionError, which is not a ValueError, that
    json.loads raises for arrays or objects nested deeper than it parses.
    """
    try:
        return json.loads(MATRIX.read_text(encoding="utf-8")), None
    except FileNotFoundError:
        return None, "no such file"
    except IsADirectoryError:
        return None, "a directory, not a file"
    except OSError as exc:
        return None, exc.strerror or str(exc)
    except (ValueError, RecursionError) as exc:
        return None, str(exc)


def sentences(description):
    """The sentences of a schema description: the pieces of `description` split on ". ", a
    period and a space, each keeping its period."""
    pieces = description.split(". ")
    return [piece + "." for piece in pieces[:-1]] + pieces[-1:]


def schema_sentences():
    """(the sentences WILD_SENTENCES picks from the field descriptions in SCHEMA, in its
    order, []), or (None, the failure lines naming why they could not be picked).

    The file is read with the reasons ``read_matrix`` gives for matrix.json. A field's
    description is the string at ``$defs.technique.properties.<field>.description``, and each
    entry of WILD_SENTENCES must pick out exactly one of its sentences.
    """
    source = SCHEMA.relative_to(ROOT).as_posix()
    try:
        schema = json.loads(SCHEMA.read_text(encoding="utf-8"))
    except FileNotFoundError:
        reason = "no such file"
    except IsADirectoryError:
        reason = "a directory, not a file"
    except OSError as exc:
        reason = exc.strerror or str(exc)
    except (ValueError, RecursionError) as exc:
        reason = str(exc)
    else:
        reason = None
    if reason is not None:
        return None, [f"{source} is missing or does not parse: {reason}"]
    picked, reasons = [], []
    for field, words in WILD_SENTENCES:
        description = schema
        for key in ("$defs", "technique", "properties", field, "description"):
            description = description.get(key) if isinstance(description, dict) else None
        if not isinstance(description, str):
            reasons.append(f"{source}: no description string at "
                           f"$defs.technique.properties.{field}.description, which the "
                           f"README's {field} sentence is copied from")
            continue
        found = [s for s in sentences(description) if words in s]
        if len(found) != 1:
            reasons.append(f"{source}: the {field} description holds {len(found)} sentences "
                           f"containing \"{words}\", where the README's row copies exactly one")
            continue
        picked.append(found[0])
    return (None, reasons) if reasons else (picked, [])


# What ``wrong_shape`` asks of a key it reads from an object: present, with any value;
# present, as a string; absent, null or a string; absent, null or an array of strings. Each
# but the first is worded as the reason line words it.
ANY, STRING = "any value", "a string"
STRING_OR_NULL, STRINGS_OR_NULL = "a string or null", "an array of strings or null"

# What this check needs from matrix.json, in the order ``wrong_shape`` checks it: each array,
# whether the top level must hold it (an absent attackClasses is read as no families), and the
# keys of its objects, with what each must hold. An id is a string, as
# scripts/check_canonical_classes.py asks, and so is a name, category or description, which
# the check uses as text. A technique's tactic, family and evidenceTier, which the check
# groups techniques by, are each absent, null or a string, and a family's techniques, which it
# sorts beside technique ids, are absent, null or an array of strings. ``order`` is only
# compared and written as text, so it may hold any value, and so may the top-level
# ``version``, which may also be absent; a key the check only tests for emptiness, as it does
# ``hmaChecks``, is not listed.
SHAPE = (
    ("techniques", True, (("id", STRING), ("name", STRING), ("tactic", STRING_OR_NULL),
                          ("family", STRING_OR_NULL), ("evidenceTier", STRING_OR_NULL))),
    ("tactics", True, (("id", STRING), ("name", STRING), ("order", ANY))),
    ("attackClasses", False, (("id", STRING), ("category", STRING), ("description", STRING),
                              ("techniques", STRINGS_OR_NULL))),
)


def json_type(value):
    """The JSON type of a parsed value, with its article, as in "an array" or "null"."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "a boolean"
    if isinstance(value, (int, float)):
        return "a number"
    if isinstance(value, str):
        return "a string"
    if isinstance(value, list):
        return "an array"
    return "an object"


def wrong_value(item, field, kind, where):
    """None when the object ``item`` holds ``field`` as ``kind`` asks, or the reason it does
    not; ``where`` names the object, as in "techniques[0]"."""
    if field not in item:
        return None if kind in (STRING_OR_NULL, STRINGS_OR_NULL) else f"{where} has no {field}"
    value = item[field]
    if kind == ANY or (value is None and kind != STRING):
        return None
    if kind == STRINGS_OR_NULL:
        if not isinstance(value, list):
            return f"{where}.{field} is {json_type(value)}, not {kind}"
        for n, entry in enumerate(value):
            if not isinstance(entry, str):
                return f"{where}.{field}[{n}] is {json_type(entry)}, not a string"
        return None
    if not isinstance(value, str):
        return f"{where}.{field} is {json_type(value)}, not {kind}"
    return None


def wrong_shape(matrix):
    """None when the parsed matrix.json holds what ``SHAPE`` says this check needs from it,
    or the reason it does not, naming the first place that fails in the words
    scripts/check_canonical_classes.py uses, as in "techniques[0] has no id"."""
    if not isinstance(matrix, dict):
        return f"the top level is {json_type(matrix)}, not an object"
    for key, required, fields in SHAPE:
        if key not in matrix:
            if required:
                return f"the top level has no {key} key"
            continue
        items = matrix[key]
        if not isinstance(items, list):
            return f"{key} is {json_type(items)}, not an array"
        for index, item in enumerate(items):
            if not isinstance(item, dict):
                return f"{key}[{index}] is {json_type(item)}, not an object"
            for field, kind in fields:
                cause = wrong_value(item, field, kind, f"{key}[{index}]")
                if cause is not None:
                    return cause
    return None


def main(argv):
    # An argument this script does not know ends the run with exit 2 before anything is
    # read or written: a mistyped --fix must not report the README as checked. argparse
    # acts on --help or -h where it stands and names the arguments it does not know only
    # once it has read them all, so help beside such an argument prints the usage and
    # exits 0; that run reads and writes nothing either.
    parser = argparse.ArgumentParser(description=DESCRIPTION, allow_abbrev=False)
    parser.add_argument("--fix", action="store_true",
                        help="rewrite the family tables from matrix.json, on the page "
                             "that holds them")
    args = parser.parse_args(argv)

    matrix, cause = read_matrix()
    if cause is not None:
        print(f"matrix.json is missing or does not parse: {cause}", file=sys.stderr)
        return 1
    cause = wrong_shape(matrix)
    if cause is not None:
        print(f"matrix.json parses but has the wrong shape: {cause}", file=sys.stderr)
        return 1
    pages = Pages(ROOT)

    if args.fix:
        fixed = fix_class_tables(matrix, pages)
        # Without the markers there is no block to rewrite, so nothing is written and the
        # tables are not reported current; the marker failure below ends the run with 1.
        if fixed is None:
            print("NOT FIXED: wrote nothing, as the family tables could not be found; "
                  "see the marker failure below", file=sys.stderr)
        elif fixed[1] != pages.texts[pages.names.index(fixed[0])]:
            (ROOT / fixed[0]).write_text(fixed[1], encoding="utf-8")
            pages = Pages(ROOT)
            print("FIXED: rewrote the family tables from matrix.json")
        else:
            print("OK: family tables already current")
    readme = pages.text

    tactics = matrix["tactics"]
    techniques = matrix["techniques"]
    classes = matrix.get("attackClasses", [])

    tiers = {}
    for t in techniques:
        tiers[t.get("evidenceTier")] = tiers.get(t.get("evidenceTier"), 0) + 1

    with_detection = sum(1 for t in techniques if not empty(t.get("hmaChecks")))
    with_control = sum(1 for t in techniques if not empty(t.get("oasbControls")))
    with_lab = sum(1 for t in techniques if not empty(t.get("dvaaValidation")))

    total = len(techniques)
    failures = [f"{name}: missing; README.md hands this page text that the check reads"
                for name in pages.missing]

    def require(pattern, expected, label, text=readme, source="matrix.json", stated=True,
                flags=0):
        """The README states this wording at least once, and every occurrence carries
        the measured number(s).

        `pattern` captures each stated number as a group, in the order of `expected`.
        Checking every occurrence, rather than that the right number appears
        somewhere, is what catches a count repeated in a second section (Use cases,
        Purpose) going stale while the first copy still matches. `text` is the README
        or a line-preserving subset of it; with `stated=False` the wording may be
        absent, but any occurrence must still carry the measured number(s).
        """
        want = tuple(str(v) for v in expected)
        found = list(re.finditer(pattern, text, flags))
        if not found and stated:
            failures.append(f"README does not state {label} ({', '.join(want)})")
        # The line breaks are counted on from the previous occurrence: counting them from
        # the start of the text for each one made many differing occurrences take time in
        # proportion to their number times the size of the README.
        line, counted = 1, 0
        for m in found:
            if m.groups() != want:
                line += text.count("\n", counted, m.start())
                counted = m.start()
                failures.append(
                    f"{pages.where(line)}: \"{m.group(0)}\" does not match {source} "
                    f"({label}: {', '.join(want)})"
                )

    count_wordings = []

    def count(pattern, expected, label):
        """`require` for a matrix.json count, which any README line may state."""
        count_wordings.append(pattern)
        require(pattern, expected, label)

    observed = tiers.get("observed", 0)
    validated = tiers.get("validated", 0)
    adapted = tiers.get("adapted", 0)

    count(r"\b(\d+) tactics\b", [len(tactics)], "tactics")
    count(r"\*\*(\d+) techniques\*\*", [total], "techniques")
    count(r"\b(\d+) tactics and (\d+) techniques\b", [len(tactics), total],
          "tactics and techniques")
    # Families: the entries of attackClasses. A heading of the family tables counts the
    # families of one category, and the block is held to its rendering above, so the total
    # is read on the text outside the block.
    count_wordings.append(r"\b(\d+) families\b")
    require(r"\b(\d+) families\b", [len(classes)], "families", text=outside_class_block(readme))
    count(r"\*\*(\d+) families\*\*", [len(classes)], "families")
    count(r"(?m)^## Families \((\d+)\)$", [len(classes)], "families")

    # Evidence tiers, in the overview wording and in the Use cases wording.
    count(r"\*\*(\d+) techniques with real-world evidence\*\*", [observed], "observed")
    count(r"\b(\d+) of the (\d+) techniques carry real-world evidence\b",
          [observed, total], "observed of total")
    count(r"\*\*(\d+) techniques validated in controlled lab environments\*\*",
          [validated], "validated")
    count(r"\b(\d+) are validated in controlled lab environments\b", [validated],
          "validated")
    count(r"\*\*(\d+) techniques adapted from traditional environments\*\*",
          [adapted], "adapted")
    count(r"\b(\d+) are adapted from traditional environments\b", [adapted], "adapted")

    # Coverage claims. Detection and defensive control are stated as universal,
    # so they must actually hold for every technique. The lab-scenario claim is
    # stated as a ratio because it does not.
    if with_detection != total:
        gaps = [t["id"] for t in techniques if empty(t.get("hmaChecks"))]
        failures.append(
            f"README claims every technique maps to automated detection, "
            f"but {total - with_detection} do not: {gaps}"
        )
    if with_control != total:
        gaps = [t["id"] for t in techniques if empty(t.get("oasbControls"))]
        failures.append(
            f"README claims every technique maps to a defensive control, "
            f"but {total - with_control} do not: {gaps}"
        )
    count(
        r"\b(\d+) of the (\d+) (?:also )?carry a reproducible lab scenario\b",
        [with_lab, total],
        "lab scenario of total",
    )

    # The offset of every line break, found once: a row's line number is then a bisection,
    # where counting the breaks before each row made many rows take time in proportion to
    # their number times the size of the README.
    breaks = [m.start() for m in re.finditer("\n", readme)]

    def line_of(pos):
        return bisect.bisect_left(breaks, pos) + 1

    # Matrix overview: one row per tactic, stating its name, kill chain stage (`order`)
    # and technique count. The name and the link target stop at a line break: a row is one
    # line, and a class that crosses line breaks scanned from every line that starts "| ["
    # to the end of the README and back.
    per_tactic = {}
    for t in techniques:
        per_tactic[t.get("tactic")] = per_tactic.get(t.get("tactic"), 0) + 1
    tactic_by_id = {t["id"]: t for t in tactics}
    tactic_rows = {}
    for m in re.finditer(
            r"(?m)^\| \[([^\]\n]+)\]\(tactics/([^)\n]+)\.md\) \| (\d+) \| (\d+) \|", readme):
        name, tid, stage, stated = m.groups()
        line = pages.where(line_of(m.start()))
        tactic = tactic_by_id.get(tid)
        if tactic is None:
            failures.append(f"{line}: tactic row links tactics/{tid}.md, "
                            f"which is not a tactic in matrix.json")
            continue
        if tid in tactic_rows:
            failures.append(f"{line}: second row for tactic {tid} "
                            f"(first at {tactic_rows[tid]})")
            continue
        tactic_rows[tid] = line
        want = (tactic["name"], str(tactic["order"]), str(per_tactic.get(tid, 0)))
        if (name, stage, stated) != want:
            failures.append(
                f"{line}: tactic row \"{name} | {stage} | {stated}\" does not match "
                f"matrix.json ({tid} name, kill chain stage, techniques: {' | '.join(want)})"
            )
    for tid in tactic_by_id:
        if tid not in tactic_rows:
            failures.append(f"README per-tactic table has no row for tactic {tid}")

    # Evidence Standard: one row per tier, stating its count and its share of all
    # techniques as a whole percentage.
    tier_rows = {}
    for m in re.finditer(r"(?m)^\| \*\*(\w+)\*\* \|.*\| (\d+) \((\d+)%\) \|$", readme):
        tier, stated, pct = m.group(1).lower(), m.group(2), m.group(3)
        line = pages.where(line_of(m.start()))
        if tier not in TIERS:
            failures.append(f"{line}: \"{m.group(1)}\" is not an evidence tier "
                            f"({', '.join(TIERS)})")
            continue
        if tier in tier_rows:
            failures.append(f"{line}: second row for tier {tier} "
                            f"(first at {tier_rows[tier]})")
            continue
        tier_rows[tier] = line
        n = tiers.get(tier, 0)
        want = (str(n), str(percent(n, total)))
        if (stated, pct) != want:
            failures.append(
                f"{line}: \"{stated} ({pct}%)\" does not match matrix.json "
                f"({tier}: {want[0]} of {total}, {want[1]}%)"
            )
    for tier in TIERS:
        if tier not in tier_rows:
            failures.append(f"README evidence tier table has no row for {tier}")

    # The field table's wildPrevalence, wildSampleCount row: its description cell, up to the
    # next "|" no backslash escapes, must hold each sentence WILD_SENTENCES picks from the
    # schema, as the schema states it, as one of the cell's own sentences: the pieces of its
    # text, once spaces and tabs at either end are removed, split as a description is. So a
    # schema sentence that stands only inside a longer sentence of the cell, as one with words
    # removed from its start does in the row's copy of the old one, is not held. Every row
    # read is checked, and the README must state one.
    picked, reasons = schema_sentences()
    failures.extend(reasons)
    schema_source = SCHEMA.relative_to(ROOT).as_posix()
    wild_rows = 0
    for m in re.finditer(r"(?m)^" + re.escape(WILD_ROW) + r"((?:[^|\\\n]|\\.)*)", readme):
        wild_rows += 1
        line = pages.where(line_of(m.start()))
        cell = sentences(m.group(1).strip(" \t"))
        for (field, words), sentence in zip(WILD_SENTENCES, picked or ()):
            if sentence.replace("|", "\\|") not in cell:
                failures.append(
                    f"{line}: the wildPrevalence, wildSampleCount row does not hold, as a "
                    f"whole sentence and as {schema_source} states it, the {field} sentence "
                    f"containing \"{words}\": \"{sentence}\""
                )
    if not wild_rows:
        failures.append(f"README field table has no row for wildPrevalence, wildSampleCount "
                        f"(a line starting \"{WILD_ROW}\")")

    failures.extend(check_class_tables(matrix, pages))

    # Related-project figures, read only from the README lines that name the project.
    related = json.loads(RELATED.read_text(encoding="utf-8"))
    dvaa = related["dvaa"]
    kinds = {kind: entry["count"] for kind, entry in dvaa["agentsByKind"].items()}
    if sum(kinds.values()) != dvaa["agents"]:
        failures.append(
            f"related-projects.json: dvaa.agentsByKind counts sum to {sum(kinds.values())}, "
            f"dvaa.agents is {dvaa['agents']}"
        )
    # Each README line is classified once: the lookups that find the characters failing a
    # line also give the line with such characters removed, which decides whether it names
    # DVAA.
    lines = [classified(line) for line in readme.split("\n")]
    naming = [names(stripped, "DVAA", bool(hidden), spans, labels, unsure)
              for (_, stripped, hidden), spans, (labels, unsure)
              in zip(lines, span_lines(lines), page_labels(pages, lines))]
    dvaa_lines = lines_naming(lines, naming)
    pinned = "related-projects.json"
    # Every DVAA wording is read in any letter case: DVAA itself writes "Attack Categories".
    # re.ASCII keeps that to ASCII letters and digits: without it "[A-Za-z]" also matches
    # U+0130, U+0131, U+017F (long s) and U+212A (Kelvin sign), and an "i" or "s" in a
    # wording matches the first three. re.ASCII would also narrow \b to ASCII word
    # characters and read "é21 agents" as "21 agents". A Unicode \b is not enough either:
    # it counts no combining mark as a word character, so "é" written as "e" and U+0301
    # was read. Each wording is bounded instead by the absence of a Unicode word character
    # or a combining mark on either side: a wording glued to a letter, digit or combining
    # mark of any script is not read. Both bounds stay inside the pattern, so that where
    # one start position matches at several lengths ("13 categories x categories" holds
    # "13 categories") a mark glued to the longer wording leaves the shorter one read.
    # The mark part of the class is built from the DVAA lines alone, not from every code
    # point: a mark that stands on none of them can stand beside no wording. It holds each
    # run of consecutive marks that has a mark on those lines, so it is never larger than
    # a table of every mark.
    on_dvaa_lines = dict(text=dvaa_lines, source=pinned, flags=re.IGNORECASE | re.ASCII)
    glue = r"(?u:[\w" + combining_marks_in(dvaa_lines) + r"])"

    def wording(words):
        """The pattern for "N <words>", with no Unicode word character and no combining
        mark directly before or after it."""
        return r"(?<!" + glue + r")(\d+) " + words + r"(?!" + glue + r")"

    require(wording("agents"), [dvaa["agents"]], "DVAA agents", **on_dvaa_lines)
    require(wording("deliberately vulnerable"), [kinds["deliberatelyVulnerable"]],
            "DVAA deliberately vulnerable agents", **on_dvaa_lines)
    require(wording("hardened reference"), [kinds["hardenedReference"]],
            "DVAA hardened reference agents", **on_dvaa_lines)
    require(wording("control-protected variants?"), [kinds["controlProtectedVariant"]],
            "DVAA control-protected variants", **on_dvaa_lines)
    # "N vulnerable agents" counts only the agents DVAA labels vulnerable.
    require(wording("(?:deliberately )?vulnerable agents?"), [kinds["deliberatelyVulnerable"]],
            "DVAA vulnerable agents", stated=False, **on_dvaa_lines)
    # The count is read under any name: "N categories" with up to two words, each a run
    # of ASCII letters and hyphens, between the number and the noun.
    require(wording("(?:[A-Za-z-]+ ){0,2}categories"), [dvaa["vulnerabilityCategories"]],
            "DVAA vulnerability categories", **on_dvaa_lines)

    # The HackMyAgent and OASB figures, read on every README line.
    figures = []
    for project, field, pattern in RELATED_WORDINGS:
        entry = related.get(project)
        value = entry.get(field) if isinstance(entry, dict) else None
        if type(value) is not int:
            failures.append(f"{pinned}: {project}.{field} is not a whole number")
            continue
        require(pattern, [value],
                f"{project}.{field}, read from release {entry.get('sourceVersion')}",
                source=pinned)
        figures.append(f"{project}.{field}={value}")

    # The matrix version where the README states it, and each month and year on a line
    # stating it, which is when CHANGELOG.md says that version was released.
    version = str(matrix.get("version"))
    for pattern, stated in VERSION_WORDINGS:
        require(pattern, [version], "matrix version", stated=stated)
    released = None
    if CHANGELOG.is_file():
        released = release_month(CHANGELOG.read_text(encoding="utf-8"), version)
    version_lines = set()
    for number, (line, stripped, _) in enumerate(lines, 1):
        if not any(re.search(pattern, stripped) for pattern, _ in VERSION_WORDINGS):
            continue
        version_lines.add(number)
        for m in MONTH_YEAR.finditer(line):
            if released is None:
                failures.append(
                    f"{pages.where(number)}: \"{m.group(0)}\" is read against the CHANGELOG.md "
                    f"release heading of version {version}, and there is none"
                )
            elif m.groups() != released:
                failures.append(
                    f"{pages.where(number)}: \"{m.group(0)}\" does not match CHANGELOG.md "
                    f"(version {version} released {' '.join(released)})"
                )

    # Each technique id where the README writes one, the name, tactic and evidence tier
    # written beside it, and the technique citation with its link and its year, which is
    # the year CHANGELOG.md gives the release of the matrix version.
    technique_by_id = {t["id"]: t for t in techniques}
    tactic_by_name = {t["name"].lower(): t for t in tactics}
    technique_lines = set()
    cited = False
    for number, (_, stripped, _) in enumerate(lines, 1):
        ids = list(TECHNIQUE_ID.finditer(stripped))
        if not ids:
            continue
        technique_lines.add(number)
        where = pages.where(number)
        for m in ids:
            tid = m.group(0)
            technique = technique_by_id.get(tid)
            if technique is None:
                failures.append(f"{where}: \"{tid}\" is not a technique id in matrix.json")
                continue
            name = technique["name"]
            after = NAME_AFTER.match(stripped, m.end())
            if after and after.group(1) != name:
                failures.append(f"{where}: \"{tid} ({after.group(1)})\" does not match "
                                f"matrix.json ({tid} name: {name})")
            if not stripped.endswith(" (", 0, m.start()):
                continue
            before = stripped[:m.start() - 2]
            if not before.endswith(name) or re.search(r"[\w-]$", before[:-len(name)]):
                failures.append(f"{where}: the text before \"({tid}\" does not end with its "
                                f"name in matrix.json ({tid} name: {name})")
            items = ITEMS_AFTER.match(stripped, m.end())
            for item in (items.group(1).split(", ")[1:] if items else ()):
                tactic = tactic_by_name.get(item.lower())
                if tactic is not None and tactic["id"] != technique.get("tactic"):
                    want = tactic_by_id.get(technique.get("tactic"), {}).get("name")
                    failures.append(f"{where}: \"{item}\" does not match matrix.json "
                                    f"({tid} tactic: {want})")
                tier = item.split(" ", 1)[0].lower()
                if tier in TIERS and tier != technique.get("evidenceTier"):
                    failures.append(f"{where}: \"{item}\" does not match matrix.json "
                                    f"({tid} evidence tier: {technique.get('evidenceTier')})")
        cites = [c.group(1) for c in TECHNIQUE_CITATION.finditer(stripped)]
        if cites:
            cited = True
            for m in ids:
                if m.group(0) not in cites:
                    failures.append(f"{where}: \"{m.group(0)}\" on the citation of "
                                    f"{' and '.join(cites)} names another technique")
            for m in YEAR.finditer(stripped):
                if released is None:
                    failures.append(
                        f"{where}: \"{m.group(0)}\" is read against the CHANGELOG.md release "
                        f"heading of version {version}, and there is none"
                    )
                elif m.group(0) != released[1]:
                    failures.append(
                        f"{where}: \"{m.group(0)}\" does not match CHANGELOG.md "
                        f"(version {version} released {released[1]})"
                    )
    if not cited:
        failures.append("README does not state a technique citation (\"Threat Matrix T-N\")")

    # The STIX version where the README states it, which is the spec_version the objects of
    # the committed bundle carry; a bundle whose objects disagree gives nothing to read.
    stix_source = STIX_BUNDLE.relative_to(ROOT).as_posix()
    stix_lines = {number for number, (_, stripped, _) in enumerate(lines, 1)
                  if STIX_VERSION.search(stripped)}
    if not STIX_BUNDLE.is_file():
        failures.append(f"{stix_source}: missing; the STIX version the README states is "
                        f"read from its objects' spec_version")
    else:
        bundle = json.loads(STIX_BUNDLE.read_text(encoding="utf-8"))
        spec_versions = sorted({str(o.get("spec_version"))
                                for o in bundle.get("objects", ())})
        if len(spec_versions) != 1:
            failures.append(f"{stix_source}: its objects carry {len(spec_versions)} "
                            f"spec_version values ({', '.join(spec_versions)}), and the "
                            f"STIX version the README states is read from the one they share")
        else:
            require(STIX_VERSION.pattern, spec_versions, "STIX version", source=stix_source,
                    stated=False)

    # A wording is not read when a character `hiding_kind` names stands inside it ("age"
    # U+00AD "nts", "22" U+200B " agents", "tac" U+00AD "tics"), or when a Hangul filler or
    # combining mark is glued to a DVAA wording (U+3164 "22 agents", "agents" U+034F), so
    # the character fails the line instead of leaving its figure unchecked. That holds for
    # every line that names DVAA or states a matrix.json count once such characters are
    # removed: "DV" U+200B "AA" names DVAA, and "8 tac" U+00AD "tics" states a count the
    # check cannot read.
    for number, ((line, stripped, hidden), named) in enumerate(zip(lines, naming), 1):
        if not hidden:
            continue
        readers = []
        if named:
            readers.append(("naming DVAA", "DVAA"))
        if any(re.search(pattern, stripped) for pattern in count_wordings):
            readers.append(("stating a matrix.json count", "count"))
        if number in version_lines:
            readers.append(("stating the matrix version", "version"))
        if number in technique_lines:
            readers.append(("stating a technique id", "technique id"))
        if number in stix_lines:
            readers.append(("stating the STIX version", "STIX version"))
        if not readers:
            continue
        where = " and ".join(phrase for phrase, _ in readers)
        wordings = " and ".join(name for _, name in readers)
        for column, c in hidden:
            label = " ".join(filter(None, (f"U+{ord(c):04X}", unicodedata.name(c, ""))))
            failures.append(
                f"{pages.where(number)}:{column}: a line {where} carries {label}, "
                f"{hiding_kind(c)}, which can hide a figure from the {wordings} wordings; "
                f"remove it"
            )

    related_summary = (
        f"DVAA {dvaa['sourceVersion']}: {dvaa['agents']} agents "
        f"({', '.join(f'{k}={v}' for k, v in kinds.items())}), "
        f"{dvaa['vulnerabilityCategories']} vulnerability categories; {', '.join(figures)}"
    )

    tier_total = sum(tiers.values())
    if tier_total != total:
        failures.append(
            f"evidence tiers sum to {tier_total}, expected {total} "
            f"(every technique needs exactly one tier; got {tiers})"
        )

    if failures:
        print("README claims do not match matrix.json, related-projects.json, "
              "CHANGELOG.md, stix/agent-threat-matrix-bundle.json and "
              "schema/threat-matrix-v1.2.schema.json:\n",
              file=sys.stderr)
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        print(
            f"\nmeasured: {len(tactics)} tactics, {total} techniques, "
            f"{len(classes)} families, tiers={tiers}, "
            f"detection={with_detection}/{total}, control={with_control}/{total}, "
            f"lab={with_lab}/{total}\npinned: {related_summary}",
            file=sys.stderr,
        )
        return 1

    print(
        f"README claims match matrix.json: {len(tactics)} tactics, {total} techniques, "
        f"{len(classes)} families, tiers={tiers}, "
        f"detection={with_detection}/{total}, control={with_control}/{total}, "
        f"lab={with_lab}/{total}; and related-projects.json: {related_summary}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
