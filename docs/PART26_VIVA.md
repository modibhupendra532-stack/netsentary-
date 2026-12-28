# NetSentry viva practice

[Final report](NetSentry-Report.pdf) · [Editable report](PART26_SUBMISSION.md)

## Opening pitch

“NetSentry ek Windows endpoint par network metadata ko local process aur time ke saath relate karta hai. Main do questions alag test karta hoon. Abhi suspicious activity dikh rahi hai kya? Aur kya agle ten minutes mein scan shuru hone se pehle useful warning mil sakti hai? Replay mein confirmation se false positive windows 22 se zero hue, lekin missed positive windows 4 se 8 ho gaye. Isi tradeoff ki wajah se system abhi monitor-only hai.”

## Presentation guide

| Slide | Bolne ka main point | Report page |
| --- | --- | --- |
| 1 | Project ka scope ek authorized Windows computer hai. | 2 |
| 2 | Detection aur forecast ke decision times alag hain. | 3 |
| 3 | Socket evidence weak ho to process owner unknown reh sakta hai. | 5–8 |
| 4 | Gaps, slow activity aur confirmation ka role samjhao. | 9–10 |
| 5 | 23 scan minutes detector ne flag kiye. Last minute extra review prompt se mila. | 12–13 |
| 6 | False windows kam hue, saath mein four true windows bhi lose hue. | 14 |
| 7 | Five events ke lead times ka median 302.051 seconds tha. | 15 |
| 8 | Memory variant ne 26 normal minutes mein 10 flag kiye. | 15 |
| 9 | Queue aur fleet measurements ek PC par controlled runs the. | 16 |
| 10 | New campaigns, independent devices aur separate policy verification next experiments hain. | 19 |

## Questions an examiner may ask

**1. Tumhara research contribution kya hai?**

Ek endpoint par reviewable evidence chain aur uski evaluation. Main same detector inputs par rule, anomaly aur contact context compare karta hoon. Phir historical forecast mein event lead time aur false warnings separately measure karta hoon. Kisi naye ML algorithm ka invention claim nahi hai.

**2. Detection aur forecasting ka simple example?**

Agar 10:00 par warning aayi aur annotated scan 10:05 par start hua, lead 300 seconds hai. Agar evidence 10:06 par mila, woh investigation mein kaam aayega. Usko 10:00 ki prediction mein use karna future leakage hoga.

**3. Data kahan se aaya?**

Public CIC-IDS2017 ke normalized flows detection comparison ke liye, annotated lab recordings forecast ke liye aur owner-reviewed Windows minutes normal-use checks ke liye. Inke units aur labels alag hain.

**4. 24/24 ka matlab 100% accuracy hai kya?**

Nahi. Directional detector ne 23/24 scan-labelled minutes flag kiye. Remaining case dekhkar ek review prompt add hua. Combined replay mein 24/24 aaye. Same data tuning mein use hua tha, isliye unseen traffic ki accuracy unknown hai.

**5. Training aur holdout kaise separate kiye?**

Live anomaly model trusted minutes ko time order mein 60/20/20 split karta hai. Holdout identity eligibility ko influence karta hai, isliye later data bhi chahiye. Lab forecasting ka separate reserved test split abhi unscored hai.

**6. Isolation Forest aur Random Forest dono kyun?**

Isolation Forest reviewed normal behaviour se unusual activity identify karta hai. Random Forest historical labelled windows se future event ka score seekhta hai. Dono ke objectives aur training inputs alag hain.

**7. 42/50 true positive windows aur 5/5 events dono kaise possible hain?**

Ek event se pehle multiple overlapping windows ho sakti hain. Eight windows miss hue, phir bhi har event ke liye kam se kam ek eligible early warning mili. Five events sirf ek recording group se the.

**8. Kya warning exactly five minutes pehle aati hai?**

Lead times 253.933 se 442.378 seconds ke beech the. Median 302.051 seconds tha. Ye observed distribution hai. New event par fixed warning time guarantee nahi hai.

**9. Confirmation ne kya improve kiya aur kya lose kiya?**

False positive windows 22 se zero hue. True positives 46 se 42 hue. Confirmed recall 42/50 = 84% aur coverage 80/84 = 95.24% thi. Four warm-up abstentions negative windows par the.

**10. Brier score kyun calculate kiya?**

Ye probability aur actual binary outcome ke squared difference ka average hai. Lower better hai. Burst age 0.2157 aur raw forest 0.2225 par tha. Confirmation ke final yes/no decision ke liye probability quality ka separate claim nahi hai.

**11. Slow attack kaise detect karoge?**

Distinct targets, long-term contact history, recurring intervals aur upload direction ko compare karunga. Gradual upload ke liye at least six hours ka evidence lagta hai. Cloud backup bhi match kar sakta hai. Content ke bina data theft prove nahi hota.

**12. Normal usage par false alarms ka kya result tha?**

26 owner-reviewed minutes par network-only zero, application aur process variants five each, memory variant ten. Inko add nahi kar sakte kyunki same minute overlap ho sakta hai. Is sample mein attack labels nahi the.

**13. Kya system compromise ke baad sab dekh sakta hai?**

Nahi. Offline file access, hidden activity, encrypted content aur inaccessible Windows logs visibility limit karte hain. System Health mein gap ya permission issue dekhna investigation ka pehla step hai.

**14. Risk score 70 ka matlab 70% attack chance hai?**

Nahi. Ye priority score hai. Rule, anomaly aur forecast ke available weights normalize hote hain. Threshold 70 par high priority start hoti hai. Score akela firewall permission nahi deta.

**15. Explanation kaise verify ki?**

Five network counts ke 32 subsets par omitted features ko training median se replace kiya. Baseline aur contributions ka sum actual forest score se match hua. Contact override separate dikhaya hai.

**16. Agar monitoring ruk gayi to model quiet period assume karega?**

Gap ko record karte hain aur incomplete minute ko trusted baseline se exclude karte hain. Is run mein roughly 10 hours 19 minutes ka gap tha. Continuous 24-hour observation claim nahi karunga.

**17. Kya 100 computers par run hua?**

Ek physical PC ke 49 aggregate minutes ko 100 logical identities par temporary database mein replay kiya. Total 4,900 rows the. Isse serial ingestion aur duplicate handling test hui. Real multi-device deployment pending hai.

**18. Kya 10,000 packets per second guaranteed hain?**

60-second offline callback test mein 600,000 packets store hue. Driver, adapter aur actual link behaviour ke liye alag sustained live tests chahiye.

**19. Suricata, Snort aur Zeek se better hai?**

Matched comparison nahi hua. Apna evaluated question endpoint context aur warning timing hai. Fair comparison ke liye same observations, agreed labels aur equivalent metrics chahiye.

**20. Prevention verified hai kya?**

Policy logic ke automated tests pass hue. Do admin-only native Windows tests skip hue. Real firewall application aur rollback ka success rate abhi undefined hai. Current mode monitor-only hai.

## Four-minute safe demonstration

1. **0:00–0:45** — System Health mein current timestamps, coverage aur losses dikhao. Purana gap mention karo.
2. **0:45–1:30** — ML Anomalies mein ek eligible minute ka baseline aur five contributions explain karo. Agar model unavailable hai to status honestly dikhao.
3. **1:30–2:15** — Fleet par device count aur source freshness dikhao. Shared screen par identifiers, addresses aur access grants mat dikhao. Zarurat ho to report ki diagram use karo.
4. **2:15–3:15** — Report pages 12–15 se detection, forecast aur lead time compare karo. Koi traffic generate ya firewall change mat karo.
5. **3:15–4:00** — False alarms, limited test support aur next independent experiment batao.

## Read-only checks before the viva

Run from the project root with the virtual environment active. Inspect privately before screen sharing.

~~~powershell
python run_netsentry.py --health
python scripts/inspect_network.py status
python scripts/fleet.py report
python scripts/fleet.py explain
python run_netsentry.py --prevention report
~~~

Agar live evidence stale hai, report ke verified historical graphs use karo aur clearly bolo ki ye recorded replay hai.
