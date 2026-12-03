# Phantom: demo and pitch

**One line:** "Every intruder gets their own fake network. Change your IP, and Phantom still knows you."

## Three-minute demo

The shop, the decoys, the attackers and all credentials are our own lab containers.

| Step | Time | What happens | What to say |
| --- | --- | --- | --- |
| 1. Normal day | 20 s | A customer uses the shop. The dashboard is quiet. | "Real customers never see a decoy." |
| 2. Break-in | 35 s | Attacker A guesses an SSH password and gets a shell. Their request to the real shop now fails. | "They think they are in. They are in Blackspider, and the real shop is already closed to them." |
| 3. The trap grows | 35 s | The attacker runs `cat /opt/app/dep*`. Phantom sees the planted file being opened and starts an intranet decoy. | "The command never names the file. We saw it in the system calls." |
| 4. Following them | 35 s | The attacker logs in to the intranet with the planted password and finds a shop API key. The map draws each move. | "Every password here was made for this one intruder." |
| 5. New IP | 30 s | Attacker B, an address never seen before, uses that key at the real shop. Phantom links it to the same intruder and blocks it. | "New address, same intruder. Blocked on the first request." |
| 6. Cut | 10 s | The operator presses Cut. The decoys are destroyed. | "And the network they were in never existed." |
| Close | 15 s | Measured results | Attacks tracked, customers wrongly blocked, time to block |

**If system call detection was cut:** use `cat /opt/app/deploy-keys.env` in step 3 and drop the line about system calls.

**Roles on stage:** M4 speaks, M3 types as the attacker, M1 runs the dashboard, M2 takes technical questions.

**Before each run:** run the reset script, check that a decoy is ready, and open the backup video in a spare tab.

## Demo commands

Planned commands. Update them once the real system runs. Values in `<>` come from the screen, because bait is different every time.

**Attacker A, outside**

```
curl -i http://shop/api/products          works before the break-in
ssh deploy@web-prod-01
```

**Attacker A, inside the decoy**

```
whoami
ls /opt/app
cat /opt/app/dep*
curl -s http://intranet/
curl -s -c /tmp/c -d 'user=<INTRANET_USER>' -d 'pass=<INTRANET_PASS>' http://intranet/login
curl -s -b /tmp/c http://intranet/backups
```

**Attacker A, second terminal outside**

```
curl -i http://shop/api/products          now 403
```

**Attacker B, new IP**

```
curl -i -H 'Authorization: Bearer <shop key>' http://shop/api/orders
```

Keep a script that runs the same steps, in case typing goes wrong on stage.

## Slides

Eight slides. The live demo replaces slides 4 and 5 if time is short.

| # | Slide | Content |
| --- | --- | --- |
| 1 | Phantom | Name, one line, team |
| 2 | Problem | Honeypots only record, lose people who change IP, and protect nothing |
| 3 | Idea | Own fake network, unique bait, real service protected |
| 4 | How it works | The seven steps as one picture |
| 5 | Demo | Live, with the backup video ready |
| 6 | Architecture | Gate faces intruders, brain controls Docker, no path between intruder and brain |
| 7 | Results | Measured numbers only, plus escape tests passed |
| 8 | Limits and next steps | Virtual machines, more decoy types, what existed before the event |

## Judge questions

**Isn't this just a honeypot?**
A honeypot records. Phantom also creates new decoys in response to the intruder, follows them between systems, and protects a real service.

**What existed before the event?**
Blackspider, our open-source SSH honeypot, at commit `902bb39`. The gate, the brain, the intranet decoy, the planted credentials and the dashboard were built here. (Say this only if it is true on the day.)

**How do you recognize someone who changes IP?**
Each planted key is made for one intruder. When a key is used, we know whose trap it came from.

**What if they share the key with someone else?**
Then Phantom links the second person to the first. Either way, nobody has a legitimate reason to hold that key.

**Could an intruder use your decoys to attack others?**
The trap networks have no route to the internet, and nothing is published on the venue network. We run escape tests for this and can show them live.

**Can they break out of the container?**
A container shares the host's kernel, so it is not perfect isolation. We drop privileges, limit resources and destroy decoys after 15 minutes. Production use needs virtual machines.

**What about blocking innocent people?**
A block needs a login to a decoy or the use of a planted key. Connecting alone does not trigger one. Blocks expire after an hour and can be undone.

**Can an expert tell it is fake?**
Yes, with effort. We removed the obvious signs, and some remain, such as `strace` in the process list. By then they have logged in, so the block is already in place.

**Why no AI?**
The blocking decisions are fixed rules, so every block has a clear reason. Blackspider can also label commands with MITRE ATT&CK tactics using a small model. (Mention this only if it was built.)

**What is the weakest point?**
An intruder who never touches a decoy. Phantom adds to normal security and does not replace it.
