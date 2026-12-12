"use strict";
/* v3 native NED network root editor, distinct from canonical graph editor. */
(() => {
  function create({ $, api, state, ensureUnchanged, showForm, createField,
                    jsonField, commit, statusText }) {
  async function openNativeRoot() {
    try {
      const epoch=state.epoch;
      const response=await api("/api/models?kind=network&contextStatus=SOURCE_SCHEMA_READY&limit=100");
      ensureUnchanged(epoch);
      const options=[["","Genererat nätverk från v3-graf"]];
      for(const row of response.items||[]) {
        const ready=row.classification?.contextCoverage?.some(
          item=>item.context==="simulation_root"&&item.status==="SOURCE_SCHEMA_READY");
        if(ready)options.push([row.type,row.type]);
      }
      const current=state.document.simulation.nativeRoot;
      showForm("Välj native OMNeT++/INET-nätverksrot",container=>{
        createField(container,"NED-nätverkstyp","native-root-type",
                    current?.nedType||"","select",options);
        createField(container,"Typade NED-rootparametrar (JSON-objekt)",
                    "native-root-parameters",current?.parameters||{},"textarea");
        createField(container,"Native NED-modulvägars parametrar (slot eller slot.child → parametrar, JSON)",
                    "native-root-module-parameters",current?.moduleParameters||{},"textarea");
        createField(container,"Källbunden ICMP-prob (source, destination, count; {} = ingen)",
                    "native-root-icmp-probe",current?.icmpProbe||{},"textarea");
        createField(container,"Samtidiga ICMP-prober (JSON-lista, 1–2 källor; [] = ingen)",
                    "native-root-icmp-probes",current?.icmpProbes||[],"textarea");
        $("field-native-root-type").addEventListener("change",()=>{
          $("field-native-root-parameters").value="{}";
          $("field-native-root-module-parameters").value="{}";
          $("field-native-root-icmp-probe").value="{}";
          $("field-native-root-icmp-probes").value="[]";
        });
        const note=document.createElement("p");note.className="v3-note";
        note.textContent="Native root kräver en tom v3-graf. Befintliga resurser raderas inte. "+
          "Exempel: client med numApps=0 eller client.interfaceTable med displayAddresses=true. "+
          "Skalära INET-slots (1–4 steg) kräver källkontrakt; enkla villkor kräver uttryckligt true-värde på förälderns booleska parameter. "+
          "Källbundna ICMP-prober stöds bara för Ethernet LinearNetwork client/server; "+
          "välj en äldre enkel prob eller en lista med 1–2 olika avsändare. "+
          "NED-källschema innebär inte observerad paketleverans.";
        container.append(note);
      },async()=>{
        const type=$("field-native-root-type").value;
        const params=jsonField("native-root-parameters");
        const moduleParams=jsonField("native-root-module-parameters");
        const icmpProbe=jsonField("native-root-icmp-probe");
        const icmpProbes=jsonField("native-root-icmp-probes");
        if(!params || typeof params!=="object" || Array.isArray(params))
          throw Error("Rootparametrar måste vara ett JSON-objekt.");
        if(!moduleParams || typeof moduleParams!=="object" || Array.isArray(moduleParams))
          throw Error("Undermodulparametrar måste vara ett JSON-objekt.");
        if(!icmpProbe || typeof icmpProbe!=="object" || Array.isArray(icmpProbe))
          throw Error("ICMP-proben måste vara ett JSON-objekt.");
        if(!Array.isArray(icmpProbes))
          throw Error("Samtidiga ICMP-prober måste vara en JSON-lista.");
        if(Object.keys(icmpProbe).length && icmpProbes.length)
          throw Error("Välj antingen en enkel ICMP-prob eller flera samtidiga prober.");
        await commit(d=>{
          if(type){
            if(d.elements.length||d.relations.length||d.facts.length)
              throw Error("Native root kan bara väljas i en tom v3-graf. Exportera eller skapa ett nytt nätverk först.");
            if(d.inetOverrides.settings.length)
              throw Error("Native root kan inte kombineras med fria INI-expertinställningar.");
            d.simulation.nativeRoot={
              nedType:type,modelContract:"inet-ast-4.7.0",
              parameters:params,moduleParameters:moduleParams
            };
            if(Object.keys(icmpProbe).length)
              d.simulation.nativeRoot.icmpProbe=icmpProbe;
            if(icmpProbes.length)
              d.simulation.nativeRoot.icmpProbes=icmpProbes;
          }else{
            delete d.simulation.nativeRoot;
          }
        });
      });
    }catch(error){statusText("Native root: "+error.message);}
  }

    return openNativeRoot;
  }
  globalThis.SimV3NativeRoot = Object.freeze({create});
})();
