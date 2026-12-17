"use strict"
const extensions=[
 {id:"guard",permission:"firewall",title:"Bloqueo seguro",desc:"Exige confirmar el acceso en 60 segundos al aplicar una regla desde este navegador.",show:guardPanel},
 {id:"trace",permission:"audit",title:"Cambios de reglas",desc:"Consulta solicitudes y resultados por administrador y operación.",show:tracePanel},
 {id:"route",stable:true,title:"Ruta Tailscale",desc:"Comprueba a petición la ruta y la latencia hacia el equipo configurado.",show:routePanel},
 {id:"ports",permission:"base",title:"Exposición",desc:"Revisa escuchas generales, publicaciones Docker y destinos de UFW.",show:exposurePanel},
 {id:"energy",stable:true,title:"Energía",desc:"Consulta potencia y consumo del equipo seleccionado o abre un informe local.",show:energyPanel},
 {id:"certificates",title:"Certificados",desc:"Consulta las listas de revocación verificadas por el nodo.",show:certificatePanel}
]
const chosen=new Set()
for(const m of extensions){
 try{if(localStorage.getItem("ng.module."+m.id)==="1")chosen.add(m.id)}catch{}
}
function enabledModule(id){return chosen.has(id)}
function modulePicker(root){
 root.append(el("p","Elige qué añadir al menú de este navegador. La auditoría y la retirada de emergencia siguen disponibles siempre."))
 const grid=el("div")
 grid.className="moduleGrid"
 root.append(grid)
 if(central)root.append(el("p","El panel central exige confirmación para cada bloqueo, incluso si ocultas el módulo."))
 extensions.forEach((m,i)=>{
  if(!allowed(m.permission||m.id))return
  const card=el("article"),open=button("Abrir",()=>change(12+i))
  const toggle=button("",()=>{
   if(chosen.has(m.id))chosen.delete(m.id)
   else chosen.add(m.id)
   try{localStorage.setItem("ng.module."+m.id,chosen.has(m.id)?"1":"0")}
   catch{card.append(el("p","Preferencia válida solo hasta recargar."))}
   sync()
  })
  function sync(){
   const on=chosen.has(m.id)
   toggle.textContent=on?"Activado":"Desactivado"
   toggle.setAttribute("aria-pressed",String(on))
   toggle.setAttribute("aria-label",m.title)
   open.hidden=!on
   $("nav").children[12+i].hidden=!on
  }
  sync()
  card.append(el("h2",m.title),el("p",m.desc),toggle,open)
  grid.append(card)
 })
}
function guardPanel(root){
 const card=el("article")
 card.append(el("h2",state.active?.trial?"Confirma el acceso en la barra superior":state.active?"Regla temporal activa":"Sin regla activa"),
 el("p","Comprueba el acceso antes de confirmar. Sin confirmación, el agente intenta retirar la regla al minuto. Si confirmas, vence a los cinco minutos desde su creación. Si el agente falla, queda el límite del kernel."))
 if(state.enabled&&!state.active)card.append(button("Nueva simulación",()=>openRule()))
 root.append(card)
}
function tracePanel(){
 tableBlock("Últimos eventos de reglas",["Hora","Origen","Acción · usuario · referencia · alcance · resultado"],
 state.events.filter(e=>/^(apply|confirm|clear) · /.test(e[2])).map(([t,...r])=>[timeOf(t),...r]),"Sin cambios registrados en los últimos 100 eventos.")
}
function routePanel(root){
 const card=el("article"),result=el("p","La ruta puede cambiar después del primer paquete.")
 const run=button("Medir ruta",async()=>{
  run.disabled=true
  result.textContent="Midiendo…"
  try{
   const data=await api("route")
   result.textContent=data.route+" · "+data.ms+" ms · "+timeOf(Date.now()/1000)
  }catch(e){result.textContent=e.message}
  finally{run.disabled=false}
 })
 if(central&&state.role!=="operador"){run.disabled=true;result.textContent="Requiere permiso de operador."}
 else if(source==="Windows"){run.disabled=true;result.textContent="Sonda disponible en Linux o en el laboratorio simulado."}
 card.append(el("h2","Tailscale · una muestra"),result,run)
 root.append(card)
}
function exposurePanel(root,alerts){
 const listeners=state.rows.filter(r=>(r.direction==="listen"||r.proto==="udp")&&/^(?:0\.0\.0\.0|\[::\]|::|\*):/.test(r.local))
 tableBlock("Puntos de revisión",["Motivo","Origen","Detalle"],[...alerts,...listeners.map(r=>["Enlace general",r.app,r.local+" · "+r.proto])],"Sin avisos en esta muestra.").append(el("p","La escucha en varias interfaces no demuestra acceso desde Internet. Comprueba los avisos de inventario."))
}
function wattReport(text){
 const lines=text.trim().split(/\r?\n/)
 if(lines.length>5000)throw Error()
 const r=JSON.parse(lines.at(-1))
 const valid=n=>Number.isFinite(n)&&n>=0&&n<=1e12
 if(r.version!=="0.1.0"||r.scope!=="whole_device"||typeof r.timestamp!=="string"||!Number.isFinite(Date.parse(r.timestamp)))throw Error()
 if(!["measured","estimated","unavailable"].includes(r.quality)||(r.quality==="unavailable"?r.watts!==null:!valid(r.watts)))throw Error()
 if(r.energy_wh!=null&&(!valid(r.energy_wh)||r.energy_quality!=="estimated"))throw Error()
 return [new Date(r.timestamp).toLocaleString("es-ES"),r.watts===null?"Sin señal":r.watts+" W · "+(r.quality==="measured"?"medida":"estimada"),r.energy_wh==null?"Sin integración":r.energy_wh+" Wh · estimados"]
}
function certificatePanel(root){
 root.append(el("h2","Revocación del nodo · CRL"))
 if(!Array.isArray(state.crls)||state.crls.length!==2){
  root.append(el("p","Sin evidencia de comprobación CRL para este nodo."))
  return
 }
 for(const item of state.crls){
  root.append(el("p", (item.authority==="root"?"Raíz":"Emisora")+" · Lista "+item.number+" · "+item.revoked+" revocados · Vence "+item.expires))
 }
}
function energyPanel(root){
 const origin=source, live=el("article"), power=el("h2","Consultando potencia…"), total=el("p"), info=el("p"), stamp=el("small")
 const labels={external_meter:"Medidor externo",manual:"Estimación fija configurada",meter_unavailable:"Medidor ausente o desactualizado",no_reliable_signal:"Sin señal fiable. Se requiere batería en descarga o medidor externo.",linux_battery:"Batería Linux",win32_battery:"Batería Windows",darwin_battery:"Batería macOS"}
 live.append(el("small","EQUIPO WATT · "+origin),power,total,info,stamp)
 root.append(live)
 const active=()=>live.isConnected&&origin===source&&!!token
 async function poll(){
  if(!active())return
  if(!document.hidden){
   try{
    const row=await api("energy")
    if(!active())return
    if(row.demo===true){
     power.textContent="Laboratorio · sin lectura real"
     info.textContent="Selecciona Windows o un nodo conectado para medir el equipo."
     return
    }
    const [date,w,wh]=wattReport(JSON.stringify(row))
    if(!Number.isFinite(row.covered_seconds)||!Number.isInteger(row.gaps))throw Error()
    power.textContent=w
    total.textContent=wh+" · "+row.covered_seconds+" s cubiertos · "+row.gaps+" intervalos omitidos"
    info.textContent=labels[row.source]||"Origen desconocido"
    stamp.textContent=date+" · Acumulado del servicio durante los intervalos observados"
   }catch{
    if(!active())return
    power.textContent="Lectura no disponible"
    total.textContent=stamp.textContent=""
    info.textContent="Comprueba la conexión y la versión del nodo."
   }
  }
  if(active())setTimeout(poll,5000)
 }
 poll()
 const card=el("article"),file=el("input"),result=el("p","Selecciona un archivo JSON o JSONL de hasta 1 MiB.")
 file.type="file";file.accept=".json,.jsonl,.ndjson";file.setAttribute("aria-label","Informe de Equipo Watt")
 file.onchange=async()=>{
  const f=file.files[0]
  if(!f)return
  file.disabled=true
  try{
   if(f.size>1048576)throw Error()
   result.textContent=wattReport(await f.text()).join("  /  ")
  }catch{result.textContent="Informe incompatible o demasiado grande."}
  finally{file.disabled=false}
 }
 card.append(el("h2","Informe local · Equipo Watt 0.1.0"),el("p","Última muestra del archivo local. Verifica el origen del informe. Los datos se leen en tu navegador y pueden corresponder a otro equipo."),file,result)
 root.append(card)
}
