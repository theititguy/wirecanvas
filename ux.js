'use strict';
// Small accessible interface helpers; no requests to external services.
(function(){
  function setup(){
    const search=document.getElementById('nav-search');
    if(search){
      search.addEventListener('input',()=>{window.navSearchTerm=search.value.trim().toLowerCase();if(typeof nav==='function')nav();});
      search.addEventListener('keydown',e=>{if(e.key==='Escape'){search.value='';window.navSearchTerm='';nav();search.blur();}});
    }
    document.addEventListener('keydown',e=>{
      if((e.key==='/'||((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='k'))&&!e.altKey&&!e.shiftKey){
        const tag=document.activeElement?.tagName;
        if(tag==='INPUT'||tag==='TEXTAREA'||tag==='SELECT')return;
        e.preventDefault();search?.focus();search?.select();
      }
      if(e.key==='Escape'&&document.getElementById('nl-help-dialog'))window.nlCloseHelp();
    });
    const menu=document.getElementById('menu-toggle');
    menu?.addEventListener('click',()=>{const open=document.body.classList.toggle('nav-open');menu.setAttribute('aria-expanded',String(open));});
    document.addEventListener('click',e=>{const menu=document.querySelector('.file-menu');if(menu&&!menu.contains(e.target))menu.open=false;});

  }
  window.nlOpenHelp=function(){
    if(document.getElementById('nl-help-dialog'))return;
    const backdrop=document.createElement('div');backdrop.id='nl-help-dialog';backdrop.className='help-backdrop';
    backdrop.innerHTML=`<section class="help-dialog" role="dialog" aria-modal="true" aria-labelledby="help-heading">
      <button type="button" class="help-close" aria-label="Chiudi la guida">×</button>
      <div class="eyebrow">GUIDA RAPIDA</div><h2 id="help-heading">Come usare WireCanvas</h2>
      <p>Configura una rete completamente virtuale. Nessun apparato fisico verrà interrogato.</p>
      <div class="help-step"><b>1 · Parti dal setup rapido</b><span>Apri Setup rapido, scegli una base e personalizza VLAN e dispositivi. Controlla il riepilogo e crea la rete; uno snapshot protegge il progetto attuale. Puoi anche lavorare manualmente dalla Topologia.</span></div>
      <div class="help-step"><b>2 · Configura VLAN e firewall</b><span>Apri Pannelli switch o Porte 802.1Q per definire access, trunk e PVID. Le regole firewall usano una prima corrispondenza.</span></div>
      <div class="help-step"><b>3 · Esegui i test</b><span>Sessioni TCP / NAT per il traffico bidirezionale, Check-up rete per le anomalie e Virtual Wireshark per PCAP sintetici.</span></div>
      <div class="help-step"><b>4 · Proteggi il lavoro</b><span>Usa Snapshot ed Esporta JSON prima delle prove rischiose.</span></div>
      <p class="hint">Scorciatoia: premi <kbd>/</kbd> oppure <kbd>Ctrl+K</kbd> per cercare una sezione.</p>
      <button class="primary help-done">Ho capito</button></section>`;
    document.body.appendChild(backdrop);
    window.nlCloseHelp=()=>backdrop.remove();
    backdrop.querySelector('.help-close').onclick=window.nlCloseHelp;
    backdrop.querySelector('.help-done').onclick=window.nlCloseHelp;
    backdrop.onclick=e=>{if(e.target===backdrop)window.nlCloseHelp()};
    backdrop.querySelector('.help-close').focus();
  };
  document.addEventListener('DOMContentLoaded',setup);
})();
