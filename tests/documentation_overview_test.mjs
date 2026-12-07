import assert from 'node:assert/strict';
import {documentationPositions,documentationGeometry,DOC_WIDTH,docHeight}
  from '../webapp/legacy/documentation-layout.js';
import {projectFromV3,documentedConnectivityProbe}
  from '../webapp/legacy/sim-adapter.js';

function fixture(zoneCount,perZone=3){
  const zones=Array.from({length:zoneCount},(_,i)=>({id:'z'+i,label:'Department '+i}));
  const elements=[],relations=[];
  for(let i=0;i<zoneCount;i++)for(let j=0;j<perZone;j++){
    const id='n'+i+'-'+j;
    elements.push({id,kind:'network.device',properties:{label:'Device '+id,
      documentedType:j===0?'network.switch':'network.host',
      documentation:{scope:'DOCUMENTATION_ONLY',zoneId:'z'+i,rank:j}}});
    if(j)relations.push({id:'r'+i+'-'+j,kind:'documentation.connection',
      sourceId:'n'+i+'-0',targetId:id,properties:{scope:'DOCUMENTATION_ONLY'}});
  }
  for(let i=1;i<zoneCount;i++)relations.push({id:'trunk'+i,
    kind:'documentation.connection',sourceId:'n0-0',targetId:'n'+i+'-0',
    properties:{scope:'DOCUMENTATION_ONLY'}});
  return {schemaVersion:3,elements,relations,facts:[],
    provenance:{documentationOverview:{scope:'DOCUMENTATION_ONLY',zones,
      identityClaim:'SOURCE_DOCUMENTATION_NOT_ENGINE_EVIDENCE'}}};
}
function verify(original,label){
  const source=JSON.stringify(original);
  const first=documentationPositions(original),again=documentationPositions(original);
  assert.deepEqual(first,again,'layout must be deterministic');
  assert.equal(JSON.stringify(original),source,'layout must never mutate the source');
  const {project}=projectFromV3(original,first,label);
  assert.equal(project.nodes.length,original.elements.length);
  assert.equal(project.links.length,original.relations.length);
  assert.equal(new Set(project.nodes.map(n=>n.id)).size,project.nodes.length);
  const probed=documentedConnectivityProbe(original,project,
    project.nodes[0].id,project.nodes.at(-1).id);
  assert.equal(probed.claim,'DOCUMENTED_CONNECTIVITY_ONLY');
  assert.equal(probed.result,'DOCUMENTED_PATH_EXISTS');
  assert.equal(probed.packetsSent,0);
  assert.equal(probed.engineExecuted,false);
  assert.ok(probed.path.links.length>0);
  assert.equal(probed.path.nodes[0],project.nodes[0].id);
  assert.equal(probed.path.nodes.at(-1),project.nodes.at(-1).id);
  assert.ok(probed.path.links.every(id=>original.relations.some(l=>l.id===id)));
  assert.equal(JSON.stringify(original),source,'probe changed its source graph');
  assert.throws(()=>documentedConnectivityProbe(original,project,
    project.nodes[0].id,project.nodes[0].id),/två olika noder/);
  assert.throws(()=>documentedConnectivityProbe(original,project,
    'not-a-source-node',project.nodes[0].id),/befintliga/);
  const tampered=structuredClone(project);
  if(tampered.links.length){
    tampered.links[0].a.node='fake-link-endpoint';
    assert.throws(()=>documentedConnectivityProbe(original,tampered,
      project.nodes[0].id,project.nodes.at(-1).id),/matchar inte/);
  }
  if(original.provenance.documentationOverview.zones.length===3){
    const isolated=structuredClone(original);
    isolated.relations=isolated.relations.filter(l=>!l.id.startsWith('trunk'));
    const isolatedView=projectFromV3(isolated,
      documentationPositions(isolated),'disconnected').project;
    const none=documentedConnectivityProbe(isolated,isolatedView,'n0-0','n1-0');
    assert.equal(none.result,'NO_DOCUMENTED_PATH');
    assert.equal(none.path,null);
    assert.equal(none.packetsSent,0);
    const notDocumentation=structuredClone(original);
    notDocumentation.provenance.documentationOverview.scope='ENGINE_READY';
    assert.throws(()=>documentedConnectivityProbe(notDocumentation,project,
      project.nodes[0].id,project.nodes.at(-1).id),/källvaliderat/);
  }
  const g=documentationGeometry(project);
  assert.equal(Object.keys(g.routes).length,original.relations.length);
  const bounds=[...g.bounds];
  for(let i=0;i<bounds.length;i++)for(let j=i+1;j<bounds.length;j++){
    const [ia,a]=bounds[i],[ib,b]=bounds[j];
    assert.ok(!(a.minX<b.maxX&&b.minX<a.maxX&&a.minY<b.maxY&&b.minY<a.maxY),
      'zone overlap '+ia+' '+ib+' in '+label);
  }
  for(let i=0;i<project.nodes.length;i++)for(let j=i+1;j<project.nodes.length;j++){
    const a=project.nodes[i],b=project.nodes[j];
    assert.ok(!(a.x<b.x+DOC_WIDTH&&b.x<a.x+DOC_WIDTH&&
      a.y<b.y+docHeight(b)&&b.y<a.y+docHeight(a)),
      'node collision '+a.id+' '+b.id+' in '+label);
  }
  for(const link of project.links){
    assert.equal(link.documentationOnly,true);
    const path=g.routes[link.id];
    assert.ok(path.startsWith('M '),'route missing');
    const nums=path.match(/-?\d+(?:\.\d+)?/g).map(Number);
    assert.ok(nums.length>=4&&nums.length%2===0&&nums.every(Number.isFinite));
    const points=Array.from({length:nums.length/2},(_,i)=>[nums[i*2],nums[i*2+1]]);
    const a=g.ports.get(JSON.stringify([link.a.node,link.a.port]));
    const b=g.ports.get(JSON.stringify([link.b.node,link.b.port]));
    const rounded=p=>Math.round(p*100)/100;
    assert.deepEqual(points[0],[rounded(a.x),rounded(a.y)],'wrong source endpoint');
    assert.deepEqual(points.at(-1),[rounded(b.x),rounded(b.y)],'wrong target endpoint');
    for(let i=1;i<points.length;i++)assert.ok(
      points[i][0]===points[i-1][0]||points[i][1]===points[i-1][1],
      'diagonal link '+link.id);
    // For ordinary documented networks, each route must avoid *other node*
    // cards too, not merely unrelated department/zone rectangles.
    if(project.nodes.length<=120)for(const n of project.nodes){
      if(n.id===link.a.node||n.id===link.b.node)continue;
      for(let i=1;i<points.length;i++){
        const [x1,y1]=points[i-1],[x2,y2]=points[i];
        const crosses=(x1===x2&&x1>n.x&&x1<n.x+DOC_WIDTH&&
          Math.max(y1,y2)>n.y&&Math.min(y1,y2)<n.y+docHeight(n))||
          (y1===y2&&y1>n.y&&y1<n.y+docHeight(n)&&
          Math.max(x1,x2)>n.x&&Math.min(x1,x2)<n.x+DOC_WIDTH);
        assert.ok(!crosses,'unrelated node card crossed by '+link.id+' in '+label+' ('+n.id+')');
      }
    }
    for(const [zoneId,box] of bounds){
      const aZone=project.nodes.find(n=>n.id===link.a.node).zoneId;
      const bZone=project.nodes.find(n=>n.id===link.b.node).zoneId;
      if(zoneId===aZone||zoneId===bZone)continue;
      for(let i=1;i<points.length;i++){
        const [x1,y1]=points[i-1],[x2,y2]=points[i];
        const cross=(x1===x2&&x1>box.minX&&x1<box.maxX&&
          Math.max(y1,y2)>box.minY&&Math.min(y1,y2)<box.maxY)||
          (y1===y2&&y1>box.minY&&y1<box.maxY&&
          Math.max(x1,x2)>box.minX&&Math.min(x1,x2)<box.maxX);
        assert.ok(!cross,'foreign zone traversed '+label+', '+link.id+', '+zoneId);
      }
    }
  }
  const moving=project.nodes[0];moving.x+=11;moving.y+=7;
  const moved=documentationGeometry(project);
  assert.equal(Object.keys(moved.routes).length,project.links.length);
  // Repeated arbitrary user moves, including temporarily overlapping groups,
  // must never detach a source link or turn a route into a diagonal segment.
  const trials=original.provenance.documentationOverview.zones.length===15?150:12;
  for(let trial=0;trial<trials;trial++){
    const node=project.nodes[trial%project.nodes.length];
    const before={x:node.x,y:node.y};
    node.x=(trial*1573)%4600-500;
    node.y=(trial*931)%2700-400;
    const redraw=documentationGeometry(project);
    assert.equal(Object.keys(redraw.routes).length,project.links.length);
    for(const link of project.links){
      const points=(redraw.routes[link.id].match(/-?\d+(?:\.\d+)?/g)||[]).map(Number);
      assert.ok(points.length>=4&&points.length%2===0,'missing link '+link.id);
      const a=redraw.ports.get(JSON.stringify([link.a.node,link.a.port]));
      const b=redraw.ports.get(JSON.stringify([link.b.node,link.b.port]));
      for(const [actual,expected] of [[points[0],a.x],[points[1],a.y],
        [points.at(-2),b.x],[points.at(-1),b.y]])
        assert.ok(Math.abs(actual-expected)<.011,'detached endpoint '+link.id);
      for(let i=2;i<points.length;i+=2)
        assert.ok(points[i]===points[i-2]||points[i+1]===points[i-1],
          'diagonal moved link '+link.id);
    }
    node.x=before.x;node.y=before.y;
  }
  assert.equal(JSON.stringify(original),source,'node drag may not mutate source document');
  console.log('PASS',label,project.nodes.length,'nodes',project.links.length,'connections',bounds.length,'zones');
}
verify(fixture(1,2),'two nodes same zone');
verify(fixture(3,3),'three zones');
verify(fixture(5,3),'five zones');
verify(fixture(15,3),'fifteen zones');
verify(fixture(30,8),'30 departments with wide and tall groups');
