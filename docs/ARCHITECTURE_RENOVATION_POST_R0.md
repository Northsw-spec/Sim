# R1+ – sammanhållen arkitekturändring i PR #2

Repository: `Northsw-spec/Sim`  
Arbetsbranch: `review/architecture-renovation-2026-12-05`  
PR: [#2](https://github.com/Northsw-spec/Sim/pull/2), mot `main`, fortfarande Draft.  
Datum: 2026-12-05.

## Senaste uppföljning: faktisk typed-v2-integration och minnesorsak

Den tidigare R1+-texten nedan är korrekt som historik men inte längre den
senaste verifieringsstatusen. Efter den genomfördes en verklig IPv4-/static-
route-adapterkörning, allokeringsrotorsaken åtgärdades och en 11-fallsmatris
skalerades upp till 200 hosts. Se den nya [motorverifieringsuppföljningen](ENGINE_VERIFICATION_2026-12-05.md#uppföljning-typed-ipv4-vektorminne-och-skalning).

- Commit `163bd58` verifierade åtta typed-v2-fall i verklig INET 4.7.0:
  multi-interface, två-/trerouters-route-vägar, saknad/felaktig route, negativ
  egress/next-hop och same-seed kausal reparation. Konfiguratornamnet binds
  nu explicit från IPv4-noderna till det globala INET-modulnamnet.
- Commit `347378a` verifierade 11 skalfall 10–200 hosts. 200-host-fallet
  producerade 14 409 resultatvektorer och cirka 443 MB samplad VMS. Två
  samtidiga 100-host-fall passerade och replayades oberoende.
- `std::bad_alloc` identifierades som en upfront 1 MiB reservation per
  output-vector vid `OmnetppVectorFileWriter::registerVector()`, inte en
  host-specialgräns. Runnerns generella policy begränsar per-vector-bufferten
  till 4 KiB och total sample buffering till 16 MiB. Ingen upstream-motor,
  global kernel-inställning eller `RLIMIT_AS` ändrades.
- Slutlig 10/10 referensmatris körs efter denna dokumentationsuppdatering på
  den slutliga rena PR-HEAD; exakt SHA, rapport och råbevisindex anges i PR #2.
  Dokumentationscommitten ändrar inte motorkod, men den fräscha körningen
  binder ändå status till den slutliga revisionen.

Arkitekturbeslutet preciseras till **`REFINE`**: behåll neutral v2-modell,
versionerade adaptrar, compiler, verifierare och den enda OMNeT++/INET-motorn.
Använd v2→v1 enbart som en tillfällig intern compile-bridge. Typed VLAN och
OSPF saknar adapter och fortsätter avvisas vid exekvering; INET:s faktiska
VLAN-policy och OSPF AS/interface XML-kontrakt kräver rikare semantik och
observationer. Se source contracts och begränsningar i motorverifieringen.

**PR-beslut: `DRAFT — BLOCKED`.** Slutlig Google Chrome-körning,
andra-aktörs/annan-host replay, typed VLAN/OSPF och övrigt produktarbete är
inte godkänt av dessa IPv4- och skalfynd.

## R1+ — arkitekturens fortsatta gränser efter det historiska R0-provet

Källkod efter R0 har byggts om inom **samma PR #2**, inte en ny PR. Den gamla
motormatrisen med 10/10 avser uttryckligen en tidigare commit; inga av de nya
bindningarna har ännu samma nivå av faktisk motorverifiering.

- **Processägarskap:** En gemensam `sim/processes.py` stoppar hela avsedda
  processgruppen, inklusive barn som överlever att föräldraprocessen avslutas.
  Linux-regressionen kontrollerar detta på riktiga underprocesser.
- **Körbevis och browser:** `webapp/app.js` binder aktiva körsvar till
  run-ID, workspace epoch och dokumentfingeravtryck. En försenad HTTP-poll får
  inte återfästa äldre resultat vid ändrad topologi. SVG-dragning uppdaterar
  bara berörd nod och dess incidenta länkar.
- **Elevreparationer:** `REPAIR_OUTCOME_PASSED/FAILED` betyder bara att en
  katalogbunden rubric passerades/misslyckades. Det är **inte ett bevis för
  elevens diagnos eller avsedd kausal reparation**. Fyra negativa övningar har
  begränsade, versionsbundna strukturregler som blockerar ersatta topologier
  och orelaterade konfigurationsändringar; andra övningar är outcome-only.
- **Semantiska bindningar:** `sim/binding_registry.py` är enda registret
  över fact-kind-ägarskap. Den separata `sim/inet_ipv4_binding.py` har en
  INET 4.7.0-specifik, explicit källa för IPv4 och static routes samt
  interface-mapping `ethg[n]→ethn`. VLAN, OSPF, tjänster, trafik och faults
  förblir dokument-only och avvisas vid exekvering; faktisk korrekthet hos
  den nya IPv4/route-adaptern är **ENGINE_REVALIDATION_REQUIRED**.
- **API och säkerhet:** `sim/json_contract.py` samlar strikt JSON-parse,
  duplicerade nycklar, NaN och gränser för djup/antal element. Projektlagring
  och runner använder samma grundkontrakt. De 1 274 NED-deklarationerna är
  fortsatt `DISCOVERED_UPSTREAM`, inte 1 274 simulerade produkter.
- **Skalning:** `sim/engine_memory.py` samplar virtuell/resident minnesstorlek
  och Linux commit pressure som *diagnostik*, inte som allokeringsbevis.
  Historiska 100/200-värdsprover med `std::bad_alloc` är **fortsatt olösta**.

### Blockerande verifiering

1. Kör ren 10/10-referensmatris på **den slutliga** HEAD med exakt befintlig,
   hashpinnad OMNeT++ 6.4.0/INET 4.7.0, inte bara statiska tester.
2. Verifiera den nya v2-adaptern med verklig INET-exekvering för multi-interface
   IPv4, minst två route-topologier, positiv/negativ kontroll och bevisad
   repair-effekt. NED/INI-generering räcker inte.
3. Isolera `std::bad_alloc` vid 100/200 värdar med process-VMS, commit,
   allokeringsstack/profil och kontrollerade topologivariationer. Höj inte
   minnesgränsen utan rotorsaksbevis. Kontrollera samtidigt resursbudget vid
   två samtidiga motorkörningar.
4. Genomför oberoende replay på en annan kompatibel host, extern granskning,
   kommersiell licensbedömning och skydda `main`/PR genom GitHub-inställningar.
5. Bredda och verifiera typed-v2 VLAN/OSPF/services/traffic/fault, kausala
   undervisningsflöden och Linux-installation.

**BESLUT: DRAFT — BLOCKED.** Source-only Python/Chrome-testning är en annan
grind än verklig nätverksmotor. Ingen merge, ingen ny PR och inga påståenden
om att alla tidigare G3/R1–R4-blockerare har lösts.


## Reproducerbara utvecklargrindar

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile sim/*.py tools/*.py
node --check webapp/app.js
node --check webapp/typed-editor.js
python3 tools/browser_smoke.py
```

Dessa kommandon kräver inget ombyggt upstream-ramverk. Browser-testet kräver
webbläsare och dess Playwright-beroenden. Den verkliga motormatricen måste
köras på ett separat **rent** Git-checkout med motorn tillgänglig:

```bash
python3 tools/run_engine_matrix.py \
  --engine-root /workspace/Sim-engine \
  --allow-extension-build \
  --output work/post-r0-engine-matrix
```

Observera att referensmatrisens 10/10 inte inkluderar de nya typed-v2-bindningarna.
Separata end-to-end-prov behövs där den typade v2-modellen är den auktoritativa
konfigurationskällan, och samma snapshots/seed används i negativa och positiva
försök. Revisionsbunden råevidens och oberoende verifiering krävs.
