NETWORK LAB 0.12 — UI, SETUP RAPIDO E IMPORT PER NOME
Data: 25/11/2026

AMBITO
Intervento frontend sulla v0.11 allegata. Il motore di simulazione, il server,
le API, l'autenticazione, il database e le politiche di sicurezza non sono modificati.
Sono modificati soltanto index.html, style.css, app.js, ux.js e link_wizard.js, oltre alla documentazione
e ai nuovi test. Nessun CDN, font remoto, dipendenza runtime o contatto con apparati reali.

AGGIORNAMENTO DI UN'INSTALLAZIONE ESISTENTE
1. Conservare una copia dei cinque file frontend attuali.
2. Sostituire index.html, style.css, app.js, ux.js e link_wizard.js con quelli di questo pacchetto.
3. Ricaricare la pagina con Ctrl+F5.
Non sostituire né cancellare la cartella data, il database, le configurazioni o le credenziali.
Non serve migrare il database né modificare il reverse proxy. Il server rimane v0.11:
la versione 0.12 identifica questa revisione dell'interfaccia.
Il pacchetto completo conserva i file originali necessari anche a una nuova installazione.
Per installazione iniziale valgono README.txt e AVVIA_WINDOWS.bat.

INTERFACCIA
- Workspace scuro, gerarchia più chiara, colori piatti e maggiore leggibilità.
- Panoramica con reti del progetto, strumenti diagnostici e accesso al setup.
- Barra del progetto separata; snapshot/import/export nel menu File e strumenti.
- Navigazione mobile apribile dal pulsante Menu; ricerca sezioni e scorciatoie esistenti.
- Le sezioni avanzate, la topologia interattiva e i pannelli switch restano disponibili.

SETUP RAPIDO
Tre passaggi: Scegli una base / Personalizza / Riepilogo.
Basi: Rete semplice, Piccolo ufficio, Rete segmentata.
Parametri: fino a 6 reti private /24, VLAN da 1 a 4094, da 1 a 4 switch,
fino a 24 client e 24 server per rete, massimo complessivo 48 dispositivi cablati.
Opzioni: DHCP, Internet virtuale/NAT, separazione delle VLAN, AP e client Wi-Fi.
Gli apparati di infrastruttura e il client Wi-Fi sono aggiuntivi al limite dei cablati.
La prima rete è la rete di gestione. Gateway .1; switch .2–.5; AP .10;
client statici da .100; client Wi-Fi statico .190; server .210–.233.
DHCP .100–.199; relay router configurato sulle VLAN diverse dalla gestione,
secondo le convenzioni del motore esistente.
I server dichiarano servizi TCP virtuali 22/80/443, utili alle prove stateful.
Tutti i collegamenti e le porte sono creati coerentemente: trunk sulle dorsali,
access ai dispositivi, radio per Wi-Fi. La disposizione viene calcolata dalla
funzione topologia esistente.

Con separazione VLAN attiva vengono create soltanto regole di uscita Internet,
se richiesto: il DROP implicito del motore blocca il traffico tra VLAN.
Nella stessa VLAN resta possibile comunicare; la separazione non isola singoli host.
Con separazione disattivata vengono aggiunte regole di accesso fra tutte le VLAN.
Non vengono aggiunte regole INPUT o port forwarding né requisiti di isolamento.
Le configurazioni avanzate possono essere completate nelle sezioni esistenti.

Il riepilogo mostra esattamente quanti dispositivi, link, VLAN e regole saranno creati.
Una casella obbligatoria conferma la sostituzione della configurazione corrente.
Uno snapshot precede il salvataggio. Se lo snapshot fallisce, la rete non viene applicata.
Sono controllati permesso di modifica, progetto attivo e revisione. Un conflitto richiede
ricaricamento e nuova verifica, senza sovrascrittura forzata.
Il ripristino è disponibile da Snapshot (resta il limite esistente di 30 snapshot/progetto).
Non vengono creati nuovi account né progetti in automatico.
La bozza del builder è in memoria: uscire dal setup la mantiene nella pagina;
ricaricare la pagina la perde. Il progetto corrente non cambia prima di Crea la rete.

COLLEGAMENTO MANUALE / CORREZIONE VLAN 1
Le porte nuove propongono soltanto VLAN realmente presenti nel progetto.
Il collegamento ISP-router usa la VLAN definita del router; non impone più VLAN 1.
I due estremi dei trunk nuovi condividono una native VLAN coerente.
Una porta esistente con PVID non definita viene segnalata, senza modificarla in silenzio.
Senza VLAN, il wizard rimanda alla sezione VLAN prima della creazione.
Il passaggio ad Access svuota e disabilita il campo tagged; cambiare PVID rimuove
la stessa VLAN dalla lista tagged. Nuove porte in fibra hanno prefisso sfp.
Aggiunte etichette accessibili e gestione tastiera del dialogo.

IMPORTAZIONE PER NOME DISPOSITIVO
L'import resta quello JSON del progetto WireCanvas; non è un import CSV o un inventario libero.
- ID presente: viene conservato esattamente, inclusi ID numerici già utilizzati.
- ID mancante/null/vuoto: deriva dal campo name.
  Esempio: "Switch Uffìcio" -> "switch-ufficio".
- Gli accenti sono normalizzati; spazi e simboli diventano trattini.
- Collisioni: suffissi -2, -3, ecc., considerando prima tutti gli ID esistenti.
- I collegamenti a/b possono riferirsi a un ID o al nome univoco del dispositivo.
- Vengono risolti anche pools.server/relay, ssids.ap e forwards.target.
- Un ID esplicito ha precedenza sul nome. Gli ID generati possono essere usati come riferimenti.
- Se più dispositivi hanno lo stesso nome e un riferimento non li distingue, import bloccato:
  specificare ID espliciti e usarli nei riferimenti. Nessun collegamento viene indovinato.
- ID espliciti duplicati, dispositivi senza nome e senza ID e riferimenti sconosciuti sono rifiutati.
- La conferma indica il numero di ID generati; snapshot automatico prima della sostituzione.
Tutti gli scenari JSON originali sono verificati senza cambiamenti di contenuto.

TEST TECNICI
81 test originali passati sul backend invariato.
3 nuovi test Python verificano tutte le configurazioni generate con il motore originale:
validità, DHCP, gateway, Internet, handshake TCP e isolamento/accesso tra VLAN.
Test JavaScript: preset, limiti, subnet, duplicati, import, conservazione degli scenari originali;
rendering delle tre schermate, homepage piena/vuota, sequenza snapshot/salvataggio,
conflitto di revisione, cambio progetto, sola lettura, errore snapshot e refresh post-save.
Test HTTP autenticato: snapshot -> applicazione rete -> health -> ripristino originale.

COMANDI TEST (facoltativi; Node.js serve ai test frontend, non all'applicazione)
node test_builder_import.cjs
  Verifica generatore, controlli dei parametri e importazione per nome.
node test_builder_flow.cjs
  Verifica schermate e comportamento del salvataggio con risposte API controllate.
python -m unittest discover -v
  Esegue i test Python, compresi i test di compatibilità del builder se Node.js è disponibile.

STATO VERIFICA GRAFICA
Consultare design-qa.md per l'esito effettivo e i limiti delle verifiche browser.

AGGIORNAMENTO 0.12.1 — AZIONI SUI CAVI NELLA TOPOLOGIA
- Clic sinistro o destro sulla linea del cavo per aprire il menu contestuale.
- Configura collegamento: apre il modulo esistente del cavo scelto.
- Scollega: disattiva solo il link, che resta visibile in rosso tratteggiato.
- Ricollega: riattiva il link conservando porte, VLAN, trunk e velocità.
- Elimina cavo: chiede conferma e rimuove soltanto il link, lasciando i dispositivi e le porte.
- Cavi paralleli: selezionabili per porte e ID all'interno del menu.
- Tastiera: Tab per raggiungere il cavo, Invio/Spazio o Shift+F10 per aprire, Esc per chiudere.
- Permessi viewer rispettati; salvataggio autenticato con controllo revisione esistente.
- Richiede browser moderno con supporto HTML Popover API.
- Nessuna migrazione del DB; backend e motore invariati salvo etichetta versione.
- Test: 84 unittest e test JavaScript test_cable_actions.cjs passati; prova Chromium bloccata da ERR_BLOCKED_BY_ADMINISTRATOR. Collaudo visivo/interattivo reale da effettuare.
