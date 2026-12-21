# Rule Tune

Reading alerts gets you through a shift. It doesn't scale past one.

Northbeacon's detection team has a backlog: ten categories of bad
behavior that keep slipping past the current rule set, each one
documented from a handful of real examples but never actually turned
into something the SIEM can run automatically. Your job this week
isn't to find one more needle in one more haystack -- it's to write
the rules that find the next ten haystacks' worth, before a human
ever has to look at them.

The catch is the same one every detection engineer learns the hard
way: a rule that's too broad buries real alerts under false positives
until nobody trusts the queue anymore, and a rule that's too narrow
misses the attack the moment it varies by one byte. You don't get to
see the full test set. You only get a sample, and a scoreboard that
tells you, bluntly, how many of each mistake you just made.

Ten tasks. Ten rules. Get all of them tight enough to hold.
