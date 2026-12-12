/* Document-only overview. No physical links, INET ports, VLANs or motor state
   are inferred. Geometry is re-derived from the current view at every redraw. */
import {routeAvoidingNodes} from './documentation-rail-router.js';
export const DOC_WIDTH=174;
export const docHeight=node=>68+Math.max(0,node.ports.length-6)*4;
const compare=(a,b)=>a<b?-1:a>b?1:0;
const sizeOf=members=>{
  const columns=Math.min(4,Math.max(1,members.length>6?4:members.length>2?2:members.length));
  const heights=[];
  for(let i=0;i<members.length;i++){
    const row=Math.floor(i/columns);
    heights[row]=Math.max(heights[row]||0,docHeight(members[i]));
  }
  return {columns,heights,width:70+columns*DOC_WIDTH+(columns-1)*20,
    height:80+heights.reduce((n,h)=>n+h+16,0)};
};

/* The center is selected from declared node degree, not a string containing
   'core'. Labels guide presentation placement only and never create links. */
export function documentationPositions(document){
  const overview=document?.provenance?.documentationOverview;
  if(overview?.scope!=="DOCUMENTATION_ONLY" ||
    overview.identityClaim!=="SOURCE_DOCUMENTATION_NOT_ENGINE_EVIDENCE" ||
    !Array.isArray(overview.zones))throw Error("Dokumentationszoner saknar verifierad källidentitet.");
  const byId=new Map(document.elements.filter(e=>e.kind==="network.device"&&
    e.properties?.documentation?.scope==="DOCUMENTATION_ONLY").map(e=>[e.id,e]));
  const degree=new Map([...byId.keys()].map(id=>[id,0]));
  const external=new Map(overview.zones.map(z=>[z.id,0]));
  for(const link of document.relations.filter(l=>l.kind==="documentation.connection")){
    if(!byId.has(link.sourceId)||!byId.has(link.targetId))
      throw Error("Dokumentationslänk hänvisar till en okänd nod.");
    degree.set(link.sourceId,degree.get(link.sourceId)+1);
    degree.set(link.targetId,degree.get(link.targetId)+1);
    const az=byId.get(link.sourceId).properties.documentation.zoneId;
    const bz=byId.get(link.targetId).properties.documentation.zoneId;
    if(az!==bz){external.set(az,(external.get(az)||0)+1);
      external.set(bz,(external.get(bz)||0)+1);}
  }
  const zones=overview.zones.map((zone,index)=>{
    const members=[...byId.values()].filter(e=>e.properties.documentation.zoneId===zone.id)
      .sort((a,b)=>(degree.get(b.id)||0)-(degree.get(a.id)||0)||
        (a.properties.documentation.rank??0)-(b.properties.documentation.rank??0)||compare(a.id,b.id));
    return {id:zone.id,label:zone.label||zone.id,index,members,
      maxDegree:Math.max(0,...members.map(e=>degree.get(e.id)||0)),
      incoming:external.get(zone.id)||0};
  }).filter(z=>z.members.length);
  if(zones.reduce((n,z)=>n+z.members.length,0)!==byId.size)
    throw Error("En eller flera källnoder saknar känd zon.");
  if(!zones.length)return {positions:{},zoom:1};
  const ranked=[...zones].sort((a,b)=>b.incoming-a.incoming||b.maxDegree-a.maxDegree||
    a.index-b.index);
  const root=ranked[0];
  const rest=zones.filter(z=>z!==root);
  const choose=(test)=>{const index=rest.findIndex(test);
    return index<0?null:rest.splice(index,1)[0];};
  const server=choose(z=>z.members.length>=5&&
    z.members.length>=Math.max(...rest.map(x=>x.members.length)));
  const perimeter=choose(z=>/perimeter|brandvägg|firewall|säkerhet/i.test(z.label)||
    z.members.some(e=>/firewall/i.test(e.properties?.documentedType||"")));
  const externalWan=choose(z=>/\bwan\b|internet|extern|provider|isp/i.test(z.label));
  // Five columns are a visual target, not a fixed network-size limit. The
  // number of peripheral rows expands with additional source zones.
  const columns=Math.min(5,Math.max(2,Math.ceil(Math.sqrt(zones.length*1.6))));
  const edge=56,channel=27;
  const positioned=[];
  const put=(zone,col,row,wide=1,stack=0)=>{if(zone)positioned.push({zone,col,row,wide,stack});};
  if(zones.length<=4){
    put(root,Math.floor(columns/2),1);
    rest.forEach((zone,i)=>put(zone,i%columns,i<columns?0:2));
  }else{
    rest.slice(0,columns).forEach((z,i)=>put(z,i,0));
    const upper=rest.slice(0,columns);for(const z of upper)rest.splice(rest.indexOf(z),1);
    const around=Math.max(0,columns-1);
    const midColumns=Array.from({length:columns},(_,i)=>i)
      .filter(i=>i!==Math.floor(columns/2));
    rest.slice(0,around).forEach((z,i)=>put(z,midColumns[i],1));
    const mid=rest.slice(0,around);for(const z of mid)rest.splice(rest.indexOf(z),1);
    put(root,Math.floor(columns/2),1);
    let afterSpecial=3;
    if(columns===5){
      put(server,0,2,server?2:1);
      if(perimeter)put(perimeter,3,2);
      if(externalWan)put(externalWan,4,2);
    }else{
      let slot=0,row=2;
      for(const zone of [server,perimeter,externalWan]){
        if(!zone)continue;
        const wide=zone===server&&columns>=3?2:1;
        if(slot+wide>columns){slot=0;row++;}
        put(zone,slot,row,wide);slot+=wide;
      }
      afterSpecial=row+1;
    }
    // When the source has two small extra departments, share the otherwise
    // empty lower-center column instead of adding an unreadable fourth row.
    const canStack=columns===5&&server&&perimeter&&externalWan;
    const stacked=canStack?Math.min(2,rest.length):0;
    for(let i=0;i<stacked;i++)put(rest[i],2,2,1,i);
    for(let i=stacked;i<rest.length;i++)
      put(rest[i],(i-stacked)%columns,afterSpecial+Math.floor((i-stacked)/columns));
  }
  // Size each row from its largest real zone card. No rectangle may overlap.
  const widths=new Map(positioned.map(({zone})=>{
    const profile={nodes:zone.members.map(e=>({ports:Array.from({length:degree.get(e.id)||0})}))};
    return [zone.id,sizeOf(profile.nodes)];
  }));
  const columnWidths=Array.from({length:columns},()=>0);
  for(const p of positioned){
    const width=widths.get(p.zone.id).width;
    if(p.wide===1)columnWidths[p.col]=Math.max(columnWidths[p.col],width);
  }
  for(const p of positioned.filter(p=>p.wide>1)){
    const current=columnWidths.slice(p.col,p.col+p.wide).reduce((a,b)=>a+b,0)+
      (p.wide-1)*channel;
    if(widths.get(p.zone.id).width>current){const extra=(widths.get(p.zone.id).width-current)/p.wide;
      for(let j=0;j<p.wide;j++)columnWidths[p.col+j]+=extra;}
  }
  const columnX=[];let nextX=edge;
  for(const width of columnWidths){columnX.push(nextX);nextX+=width+channel;}
  const rowCount=Math.max(...positioned.map(p=>p.row))+1;
  const rowHeight=Array.from({length:rowCount},()=>0);
  const stackedHeight=positioned.filter(p=>p.stack>0).reduce((n,p)=>
    n+widths.get(p.zone.id).height+14,0);
  for(const p of positioned){
    const h=widths.get(p.zone.id).height;
    rowHeight[p.row]=Math.max(rowHeight[p.row],p.stack>0?h+stackedHeight:
      p.row===2&&stackedHeight?Math.max(h,stackedHeight+widths.get(p.zone.id).height):h);
  }
  const rowY=[];let y=80;
  for(const h of rowHeight){rowY.push(y);y+=h+125;}
  const positions={};
  for(const {zone,col,row,wide,stack} of positioned){
    const memberWidth=widths.get(zone.id);
    const x=columnX[col];
    const y=rowY[row]+(stack?widths.get(positioned.find(x=>x.row===row&&
      x.col===col&&x.stack===0).zone.id).height+14:0);
    const members=[...zone.members];
    // Put the gateway nearest the diagram's center-facing edge, not at an
    // arbitrary position determined by the spelling of an ID.
    const primary=members.shift();
    const ordered=row===0?[...members,primary]:[primary,...members];
    const cols=memberWidth.columns;
    let yy=y+52;
    for(let i=0;i<ordered.length;i+=cols){
      const group=ordered.slice(i,i+cols);
      const rowH=Math.max(...group.map(e=>docHeight({ports:Array.from({length:degree.get(e.id)||0})})));
      group.forEach((e,j)=>{positions[e.id]={x:x+34+j*(DOC_WIDTH+20),y:yy};});
      yy+=rowH+16;
    }
  }
  if(Object.keys(positions).length!==byId.size)throw Error("Dokumentationslayouten tappade en källnod.");
  if(Object.values(positions).some(p=>!Number.isFinite(p.x)||!Number.isFinite(p.y)||
    Math.abs(p.x)>90000||Math.abs(p.y)>90000))
    throw Error("Topologin överskrider presentationsytans gränser.");
  return {positions,zoom:1};
}

/* One stable virtual connector for every declared relationship endpoint.
   Side/offset is determined by the OTHER documented node and its zone.
   Nothing here edits NetworkDocument, allocates a real interface or emits
   a simulated packet. */
export function documentationGeometry(project){
  const nodes=new Map(project.nodes.map(n=>[n.id,n]));
  const zones=new Map();
  for(const node of project.nodes){
    if(!zones.has(node.zoneId))zones.set(node.zoneId,[]);
    zones.get(node.zoneId).push(node);
  }
  const bounds=new Map([...zones].map(([id,members])=>[id,{
    minX:Math.min(...members.map(n=>n.x))-35,
    maxX:Math.max(...members.map(n=>n.x+DOC_WIDTH))+35,
    minY:Math.min(...members.map(n=>n.y))-50,
    maxY:Math.max(...members.map(n=>n.y+docHeight(n)))+30
  }]));
  const sides=new Map(),endpointKey=(end)=>JSON.stringify([end.node,end.port]);
  const groups=new Map();
  for(const node of project.nodes)groups.set(node.id,{top:[],bottom:[],left:[],right:[]});
  for(const link of project.links.filter(e=>e.documentationOnly)){
    const a=nodes.get(link.a.node),b=nodes.get(link.b.node);
    if(!a||!b)throw Error("Dokumentationslänk utan visualiserad källnod.");
    const az=bounds.get(a.zoneId),bz=bounds.get(b.zoneId);
    const dx=b.x-a.x,dy=b.y-a.y;
    const separateZones=a.zoneId!==b.zoneId;
    const vertical=separateZones ? Math.abs((az.minY+az.maxY)-(bz.minY+bz.maxY))>100 :
      Math.abs(dy)>Math.abs(dx)*.8;
    const sa=vertical?(dy<0?'top':'bottom'):(dx<0?'left':'right');
    const sb=vertical?(dy<0?'bottom':'top'):(dx<0?'right':'left');
    groups.get(a.id)[sa].push({end:link.a,remote:b,link});
    groups.get(b.id)[sb].push({end:link.b,remote:a,link});
  }
  for(const node of project.nodes){
    const sidesFor=groups.get(node.id);
    for(const side of ['left','right','top','bottom']){
      const records=sidesFor[side].sort((a,b)=>{
        const af=side==='top'||side==='bottom'?a.remote.x:a.remote.y;
        const bf=side==='top'||side==='bottom'?b.remote.x:b.remote.y;
        return af-bf||compare(a.link.id,b.link.id);
      });
      for(let i=0;i<records.length;i++){
        const span=side==='top'||side==='bottom'?DOC_WIDTH:docHeight(node);
        const fraction=(i+1)/(records.length+1);
        const margin=13;
        const coord=margin+(span-2*margin)*fraction;
        const x=node.x+(side==='left'?0:side==='right'?DOC_WIDTH:coord);
        const y=node.y+(side==='top'?0:side==='bottom'?docHeight(node):coord);
        sides.set(endpointKey(records[i].end),{x,y,side});
      }
    }
  }
  const routes={};
  const ordered=[...project.links].filter(l=>l.documentationOnly).sort((a,b)=>compare(a.id,b.id));
  const groupCounts=new Map();
  const way=(p)=>[Math.round(p.x*100)/100,Math.round(p.y*100)/100];
  for(const link of ordered){
    const a=sides.get(endpointKey(link.a)),b=sides.get(endpointKey(link.b));
    if(!a||!b)throw Error("Dokumentationskontakt saknar unik visuell ändpunkt.");
    const na=nodes.get(link.a.node),nb=nodes.get(link.b.node);
    const zoneA=bounds.get(na.zoneId),zoneB=bounds.get(nb.zoneId);
    const laneKey=[na.zoneId,nb.zoneId].sort().join('|');
    const ordinal=groupCounts.get(laneKey)||0;groupCounts.set(laneKey,ordinal+1);
    const offset=((ordinal%2===0)?1:-1)*Math.ceil((ordinal+1)/2)*8;
    let points;
    const vertical=(a.side==='top'||a.side==='bottom')&&
      (b.side==='top'||b.side==='bottom');
    const horizontal=(a.side==='left'||a.side==='right')&&
      (b.side==='left'||b.side==='right');
    if(vertical){
      const aTop=a.side==='top';
      const upper=aTop?zoneB:zoneA,lower=aTop?zoneA:zoneB;
      const gapMid=(upper.maxY+lower.minY)/2;
      const validGap=lower.minY-upper.maxY>60;
      const laneY=validGap?gapMid+offset:(a.y+b.y)/2+offset;
      points=[way(a),[a.x,laneY],[b.x,laneY],way(b)];
    }else if(horizontal){
      const aLeft=a.side==='left';
      const left=aLeft?zoneB:zoneA,right=aLeft?zoneA:zoneB;
      const mid=(left.maxX+right.minX)/2;
      const laneX=right.minX-left.maxX>45?mid+offset:(a.x+b.x)/2+offset;
      points=[way(a),[laneX,a.y],[laneX,b.y],way(b)];
    }else{
      // A three-bend corridor when a vertically-separated gateway links a
      // horizontal neighbor. Every line segment remains rectilinear.
      points=a.side==='top'||a.side==='bottom' ?
        [way(a),[a.x,b.y],way(b)] : [way(a),[b.x,a.y],way(b)];
    }
    // Route around unrelated zone cards. These are geometric obstacles only;
    // no new network relationship is inferred by a detour.
    const collisionCount=pts=>{
      let hits=0;
      for(const [id,rect] of bounds){
        if(id===na.zoneId||id===nb.zoneId)continue;
        for(let i=1;i<pts.length;i++){
          const p=pts[i-1],q=pts[i];
          const crossesX=p[0]===q[0] && p[0]>rect.minX && p[0]<rect.maxX &&
            Math.max(p[1],q[1])>rect.minY&&Math.min(p[1],q[1])<rect.maxY;
          const crossesY=p[1]===q[1] && p[1]>rect.minY && p[1]<rect.maxY &&
            Math.max(p[0],q[0])>rect.minX&&Math.min(p[0],q[0])<rect.maxX;
          if(crossesX||crossesY){hits++;break;}
        }
      }
      return hits;
    };
    const score=pts=>{
      const intersects=collisionCount(pts);
      let travel=0;for(let i=1;i<pts.length;i++)travel+=
        Math.abs(pts[i][0]-pts[i-1][0])+Math.abs(pts[i][1]-pts[i-1][1]);
      return intersects*1000000+travel;
    };
    if(collisionCount(points)){
      const alternatives=[points];
      if(horizontal){
        const startX=a.x+(a.side==='left'?-20:20);
        const finalX=b.x+(b.side==='left'?-20:20);
        for(const y of [Math.min(zoneA.minY,zoneB.minY)-45-Math.abs(offset),
                        Math.max(zoneA.maxY,zoneB.maxY)+45+Math.abs(offset)]){
          alternatives.push([way(a),[startX,a.y],[startX,y],
            [finalX,y],[finalX,b.y],way(b)]);
        }
      }else if(vertical){
        const sy=a.side==='bottom'?zoneA.maxY+35:zoneA.minY-35;
        let dy=b.side==='top'?zoneB.minY-35:zoneB.maxY+35;
        if(b.side==='top'){
          const previous=[...bounds].filter(([id,r])=>id!==na.zoneId&&
            id!==nb.zoneId&&r.maxY<=zoneB.minY&&r.minX<b.x&&r.maxX>b.x)
            .map(([,r])=>r.maxY);
          if(previous.length){const nearest=Math.max(...previous);
            if(nearest>dy&&zoneB.minY-nearest>8)dy=(nearest+zoneB.minY)/2;
          }
        }
        const gaps=[a.x,b.x,(a.x+b.x)/2];
        const xs=[...new Set([...bounds.values()].flatMap(r=>[r.minX,r.maxX]))]
          .sort((x,y)=>x-y);
        for(let i=1;i<xs.length;i++)if(xs[i]-xs[i-1]>12)
          gaps.push((xs[i]+xs[i-1])/2);
        for(const x of gaps)alternatives.push([way(a),[a.x,sy],
          [x,sy],[x,dy],[b.x,dy],way(b)]);
      }
      points=alternatives.sort((a,b)=>score(a)-score(b))[0];
    }
    // A documented relationship must never visually pass through an
    // unrelated device card. Re-evaluate only after the simple, cheap corridor
    // route fails this geometric invariant. The bounded router never invents
    // source relations or physical INET ports.
    const hitsUnrelatedNode=pts=>project.nodes.some(node=>{
      if(node.id===na.id||node.id===nb.id)return false;
      const rx1=node.x,rx2=node.x+DOC_WIDTH;
      const ry1=node.y,ry2=node.y+docHeight(node);
      for(let i=1;i<pts.length;i++){
        const p=pts[i-1],q=pts[i];
        if(p[0]===q[0]&&p[0]>rx1&&p[0]<rx2&&
          Math.min(p[1],q[1])<ry2&&Math.max(p[1],q[1])>ry1)return true;
        if(p[1]===q[1]&&p[1]>ry1&&p[1]<ry2&&
          Math.min(p[0],q[0])<rx2&&Math.max(p[0],q[0])>rx1)return true;
      }
      return false;
    });
    // Port anchors have hundredth-pixel precision; evaluate collisions only
    // against the same rounded geometry actually serialized to SVG. Without
    // this, a micro-difference in the first two X values skips a real crossing.
    points=points.map(p=>[Math.round(p[0]*100)/100,Math.round(p[1]*100)/100]);
    if(hitsUnrelatedNode(points)||collisionCount(points)){
      const detour=routeAvoidingNodes(a,b,na,nb,project,bounds);
      if(detour&&!hitsUnrelatedNode(detour)&&!collisionCount(detour))points=detour;
    }
    const simplified=[];
    for(const raw of points){
      const p=way({x:raw[0],y:raw[1]});
      const prev=simplified.at(-1);
      if(!prev||prev[0]!==p[0]||prev[1]!==p[1])simplified.push(p);
    }
    for(let i=1;i<simplified.length;i++){
      const p=simplified[i-1],q=simplified[i];
      if(p[0]!==q[0]&&p[1]!==q[1])throw Error("Ritningslänk blev diagonal: "+link.id+" "+JSON.stringify({a,b,points:simplified}));
    }
    routes[link.id]='M '+simplified.map(p=>p.join(' ')).join(' L ');
  }
  return {routes,ports:sides,bounds};
}
