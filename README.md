# phishnet

Reads raw `.eml` files and scores how likely they are to be phishing, from
0 to 100. You can use it in the browser through a small local web page, or
from the command line. I built it as a portfolio project for my
cybersecurity master's.

It's not a spam filter. Read the limitations before trusting it on a real
inbox.

## Install

```bash
git clone https://github.com/harshilmodi2910/phishing-analyzer.git
cd phishing-analyzer
pip install -r requirements.txt
```

The command line tool runs on the standard library alone. `python-whois` is
optional and turns on live domain age lookups. Flask is only for the web UI.

## Command line

```bash
python -m phishing_analyzer.cli --file sample.eml
python -m phishing_analyzer.cli --file sample.eml --json-out report.json
python -m phishing_analyzer.cli --batch tests/sample_emails/
```

`--verbose` prints the details under each signal, `--quiet` hides the text
report, and `--weights-config path.json` loads your own weights.

```
score:     83.2 / 100
risk:      HIGH

signals:
  [X] authentication             + 22.0  3 of 3 auth checks failed or missing
  [X] suspicious_links           + 20.0  1 of 1 link(s) flagged as suspicious
  [X] attachment_flags           + 15.0  1 attachment(s) flagged
  ...
```

## Web UI

There's also a small local web interface for when the terminal is annoying. Install the requirements, then run:

    python -m phishing_analyzer.web

and open http://127.0.0.1:5050. You can drop in one or more .eml files, paste raw email source, or pick one of the sample emails. The result shows what each signal added to the score, and the weights panel lets you change the weights and watch the score move without uploading anything again.

It only listens on 127.0.0.1, it never opens links from the emails you analyze, and uploads are read in memory and not saved. If python-whois is installed the domain age check may contact WHOIS servers, and the page shows which mode it is in. There is no login, so don't expose it beyond your own machine.

## Scoring

| signal | weight | what it looks for |
|---|---|---|
| authentication | 22 | SPF, DKIM or DMARC failing, or no `Authentication-Results` header |
| suspicious_links | 20 | URL shorteners, link text that doesn't match the link, lookalike domains |
| spoofed_display_name | 17 | says PayPal, sent from somewhere else |
| attachment_flags | 15 | executables, scripts, names like invoice.pdf.exe |
| newly_registered_domain | 10 | domain registered in the last 90 days |
| reply_to_mismatch | 8 | Reply-To on a different domain than From |
| urgency_language | 8 | "act now", "your account will be suspended" |

0-29 is low, 30-59 is medium, 60 and up is high. I picked the weights and
cutoffs by gut feel, I don't have a real dataset to test them against.

If WHOIS isn't available, the domain age check guesses from the TLD and the
shape of the domain name instead. That's worse than real data, but WHOIS
servers rate limit quickly and some networks block them.

## Limitations

- A real company with broken DNS fails SPF the same way an attacker does.
- Normal marketing emails trip the urgency check a lot.
- It trusts the `Authentication-Results` header and can't verify SPF or DKIM
  itself.
- An old domain with valid SPF and a calm message will score low. So will
  mail sent from a hacked real account.

## Tests

```bash
pytest tests/
```

109 tests, also run on every push with GitHub Actions (Python 3.10-3.12).
The ten emails in `tests/sample_emails/` are made up, and the attachments in
them are fake bytes.

## A fact I didn't know before this project

DMARC exists partly because of PayPal, they got phished so badly in the
mid 2000s that they started working with Yahoo on it around 2006, which
eventually turned into the group that published the first DMARC spec in
2012. Kind of funny that a lookalike PayPal domain ended up as one of my
sample emails.

## License

MIT, see LICENSE.
