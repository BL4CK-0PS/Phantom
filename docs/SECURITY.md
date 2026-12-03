# Phantom: security and safe use

Phantom lets people run real commands on our laptops. This page keeps that safe. For Blackspider's own rules, see [BLACKSPIDER.md](BLACKSPIDER.md).

## Who we trust

| Part | Trust | Why |
| --- | --- | --- |
| Attacker containers | None | Anything can be typed there |
| SSH decoy, intranet decoy | None | Assume the intruder controls them |
| Decoy logs | None | The intruder can write to them |
| Gate | High, but exposed | It reads intruder traffic, so it has no Docker access |
| Brain | Highest | It controls Docker, so intruders have no network path to it |
| Dashboard | High | Only on `127.0.0.1`, with an operator token |

## Main threats

| Threat | Defense | Checked by |
| --- | --- | --- |
| Decoy used to attack other machines | Internal networks, no published ports | Escape tests |
| Intruder reaches the brain or shop | Separate networks, gate refuses trap networks, IP forwarding off | Escape tests |
| Container escape | Few capabilities, `no-new-privileges`, limits, 15-minute lifetime | Settings review. A kernel flaw is still a risk. |
| Command text attacks the dashboard | Plain text only, never HTML | HTML test |
| Command text attacks the database | Parameterized queries | Unit test |
| Huge or broken log lines crash the brain | Line length limit, skip bad lines | Unit test |
| Intruder uses up all traps | Five slots, 2-minute visitor limit. The shop does not depend on traps. | Load test with six attackers |
| Someone gets a real customer blocked | Blocks need a decoy login or bait use. Blocks expire and can be undone. | Customer script |

## Lab rules

- Attack only our own lab containers.
- Never connect a decoy to the venue network or the internet.
- No real names, passwords, keys or customer data anywhere.
- Never hack back.
- If a judge or visitor types in the attacker terminal, tell them every command is recorded and ask them not to enter personal information.

## Emergency stop

If a decoy reaches anything it should not:

1. Turn off Wi-Fi and unplug the network cable.
2. Stop the whole Phantom stack.
3. Keep the database file, so the team can see what happened.
4. Do not restart until the failed escape test is fixed.

M3 writes the stop command into the start script and tests it before checkpoint B.

## Before making the repo public

- [ ] `.env` is ignored and was never committed
- [ ] No real keys in the code, the images or the Git history
- [ ] Database files and logs are ignored
- [ ] Blackspider's MIT license is kept
- [ ] README says what existed before the event
