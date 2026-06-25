/* ============================================================
   COMPLIANCE RISK ASSESSMENT UNIVERSE
   Configurable inherent-risk model + control assessment engine.
   Fully offline · client-side · no dependencies.
   ============================================================ */

/* ---------- persistence (localStorage + in-memory fallback) ---------- */
const KEY='crau_v1';
let _mem=null;
const store={
  read(){ try{const r=localStorage.getItem(KEY);return r?JSON.parse(r):null;}catch(e){return _mem;} },
  write(d){ try{localStorage.setItem(KEY,JSON.stringify(d));}catch(e){_mem=d;} }
};

/* ---------- scoring scales (option presets, scores 0..3) ---------- */
const SCALES={
  qsdn:{name:'Speed (Quickly\u2026None)',opts:[['Quickly',3],['Slowly',2],['With difficulty',1],['No / Not applicable',0]]},
  lay :{name:'Likelihood (Highly likely\u2026None)',opts:[['Highly likely',3],['Maybe',2],['Not likely',1],['No / Not applicable',0]]},
  ymn :{name:'Yes / Maybe / No',opts:[['Yes',3],['Maybe',1],['No / Not applicable',0]]},
  ydmn:{name:'Yes / With difficulty / Maybe / No',opts:[['Yes',3],['With difficulty',2],['Maybe',1],['No / Not applicable',0]]},
  rev :{name:'Control present (reverse)',opts:[['Yes \u2013 control present',1],['With difficulty',2],['Maybe',3],['No control',3]]},
  sev :{name:'Severity (None\u2026High)',opts:[['None',0],['Low',1],['Medium',2],['High',3]]}
};
function scaleOpts(id){return (SCALES[id]||SCALES.sev).opts;}

/* ---------- default (editable) risk model ---------- */
function defaultModel(){
  const F=(code,label,weight,scale,q)=>({id:uid('f'),code,label,weight,scale,q});
  return {categories:[
    {id:'cat_aml',name:'AML / CTF',weight:70,factors:[
      F('A','Liquidity',5,'qsdn','How easily / quickly can the product be converted into cash or another asset class?'),
      F('B','Layering',5,'lay','Can transactions be mixed with legitimate flows and shifted between products to obscure origin?'),
      F('C','Cross-border',10,'ymn','Can the asset be transferred out of the country, including payments to third parties?'),
      F('D','Integration',5,'qsdn','Can the product be used directly or indirectly to finance further criminal activity?'),
      F('E','Accessibility',5,'qsdn','Can the product be on-boarded through non face-to-face interaction?'),
      F('F','Authorisation',5,'qsdn','Can accounts be operated by proxy without adequate due diligence?'),
      F('G','Privileges',5,'ymn','Is the product reserved to private banking / wealth-management clients?'),
      F('H','Portability',5,'ymn','Can it be transferred or novated to another institution without fresh source-of-funds review?'),
      F('I','Anonymity',5,'ymn','Do features provide anonymity for owner / beneficiary, incl. numbered accounts?'),
      F('J','Country risk',10,'ymn','Could the product be associated with or used in sanctioned / high-risk jurisdictions?'),
      F('K','Distribution',10,'ymn','Is there no apparent commercial logic (e.g. retail product sold to corporate or vice-versa)?'),
      F('L','Intermediaries',5,'qsdn','Are multiple intermediaries or third-party actors involved in transactions?'),
      F('M','Dormancy',5,'lay','Is there risk of dormant accounts being reactivated for suspicious activity?'),
      F('N','UBO structure',5,'ymn','Can it be owned / controlled by complex structures such as shell companies or trusts?'),
      F('O','Virtual assets',5,'qsdn','Does it allow integration with crypto / virtual assets posing anonymity risk?'),
      F('P','Documentation',5,'qsdn','Are documentation requirements relaxed during on-boarding?'),
      F('Q','Velocity',5,'ymn','Does it allow unusually high limits or frequent transactions that could facilitate layering?')
    ]},
    {id:'cat_fraud',name:'Fraud',weight:30,factors:[
      F('A','Account takeover',15,'qsdn','Can the product / service be exploited to take over legitimate customer accounts?'),
      F('B','Phishing',15,'ydmn','Could it be used in phishing or social-engineering schemes?'),
      F('C','Volume',10,'ymn','Does it involve a high frequency of transactions that could indicate fraud?'),
      F('D','Behaviour monitoring',10,'rev','Are there mechanisms to detect unusual usage behaviour?'),
      F('E','Access control',15,'rev','Are there robust access controls (e.g. MFA) for customers and internal users?'),
      F('F','Identification',10,'qsdn','Can it be accessed with insufficient or easily falsified identity verification?'),
      F('G','Geo-anomaly',10,'ydmn','Can it be used simultaneously from different locations (compromised credentials)?'),
      F('H','3rd-party integration',10,'ydmn','Does it integrate with third-party processors / wallets that expose fraud risk?'),
      F('I','Internal fraud',10,'ydmn','Is there high potential for internal fraud due to weak controls?')
    ]}
  ]};
}

/* ---------- model-driven scoring ---------- */
function getVal(p,catId,fId){return (p.scores&&p.scores[catId]&&p.scores[catId][fId]!=null)?+p.scores[catId][fId]:0;}
function catScore(p,cat){let s=0;cat.factors.forEach(f=>{s+=getVal(p,cat.id,f.id)*(f.weight/100);});return s;}
function modelById(id){return (DB.models||[]).find(m=>m.id===id);}
function productModel(p){return modelById(p&&p.modelId)||(DB.models&&DB.models[0])||{categories:[]};}
function compositeScore(p){const m=productModel(p);let s=0,wsum=0;(m.categories||[]).forEach(c=>{s+=catScore(p,c)*(c.weight/100);wsum+=c.weight;});return wsum?s:0;}
function band03(x){return x<=1.5?'Low':x<=2.0?'Medium':'High';}
function catWeightTotal(model){return (model.categories||[]).reduce((a,c)=>a+(+c.weight||0),0);}
function factorWeightTotal(cat){return cat.factors.reduce((a,f)=>a+(+f.weight||0),0);}

/* ---------- CRCA model ---------- */
function inherent(r){return ((+r.likelihood||0)+(+r.impact||0))/2;}
function residual(r){return ((+r.postLikelihood||0)+(+r.postImpact||0))/2;}
function bandCRCA(x){return x>=4?'High':x<=2?'Low':'Medium';}
const LIKELIHOOD=[['Virtually certain',5],['Probable',4],['Possible',3],['Unlikely',2],['Remote',1]];
const IMPACT=[['Catastrophic',5],['Major',4],['Moderate',3],['Minor',2],['None',1]];
const CONTROL=[['Strong',5],['Adequate',4],['Needs improvement',3],['Unsatisfactory',2],['None',1]];
const RESID5=[['Catastrophic',5],['Major',4],['Moderate',3],['Minor',2],['None',1]];
const RISK_TYPES=['AML/CTF','Sanctions','Fraud','Regulatory','Operational','Others'];

/* ---------- helpers ---------- */
function r2(x){return Math.round(x*1000)/1000;}
function fmt(x){return (Math.round(x*100)/100).toFixed(2);}
function uid(p){return p+'_'+Date.now().toString(36)+Math.random().toString(36).slice(2,6);}
function now(){return new Date().toISOString();}
function fmtDate(iso){if(!iso)return '\u2014';return new Date(iso).toLocaleDateString('en-GB',{day:'2-digit',month:'short',year:'numeric'});}
function fmtDateTime(iso){if(!iso)return '\u2014';return new Date(iso).toLocaleString('en-GB',{day:'2-digit',month:'short',year:'numeric',hour:'2-digit',minute:'2-digit'});}
function nextRef(risks){let mx=0;risks.forEach(r=>{const m=/R-(\d+)/.exec(r.ref||'');if(m)mx=Math.max(mx,+m[1]);});return 'R-'+String(mx+1).padStart(3,'0');}
function clip(s,n){s=String(s||'');return s.length>n?s.slice(0,n-1)+'\u2026':s;}

/* ====================== ROLES & RBAC ====================== */
const ROLES={
  MLRO:{label:'MLRO / DMLRO', short:'MLRO/DMLRO', desc:'Full access \u2014 approves assessments, manages users, and amends/closes mitigation.',
    priv:{manageUsers:true,manageModel:true,editProducts:true,createCRCA:true,editRisks:true,approve:true,createWorkItems:true,actionWorkItems:true,reviewWorkItems:true,closeWorkItems:true,manageWorkItems:true,export:true}},
  Compliance:{label:'Compliance', short:'Compliance', desc:'Creates and initiates assessments; routes mitigation; cannot approve final ratings.',
    priv:{manageUsers:false,manageModel:true,editProducts:true,createCRCA:true,editRisks:true,approve:false,createWorkItems:true,actionWorkItems:false,reviewWorkItems:true,closeWorkItems:false,manageWorkItems:false,export:true}},
  Business:{label:'Business / Function', short:'Business/Function', desc:'Actions assigned work items \u2014 comments, evidence, returns to Compliance.',
    priv:{manageUsers:false,manageModel:false,editProducts:false,createCRCA:false,editRisks:false,approve:false,createWorkItems:false,actionWorkItems:true,reviewWorkItems:false,closeWorkItems:false,manageWorkItems:false,export:true}}
};
const PRIV_LABELS={manageUsers:'Manage users',manageModel:'Edit risk models',editProducts:'Edit products & services',createCRCA:'Create / initiate CRCA',editRisks:'Add & edit risks',approve:'Approve & finalise ratings',createWorkItems:'Create & assign work items',actionWorkItems:'Action assigned work items',reviewWorkItems:'Review / route work items',closeWorkItems:'Close work items',manageWorkItems:'Amend / reassign / delete work items',export:'Export reports'};
const WI_STATUS={open:{label:'Open',color:'med'},in_progress:{label:'In progress',color:'med'},with_compliance:{label:'With Compliance',color:'med'},pending_closure:{label:'Pending closure',color:'low'},closed:{label:'Closed',color:'low'}};
function curUser(){return (DB.users||[]).find(u=>u.id===DB.currentUserId)||(DB.users||[])[0]||{name:'User',role:'MLRO',privileges:ROLES.MLRO.priv};}
function can(p){const u=curUser();return !!(u&&u.active!==false&&u.privileges&&u.privileges[p]);}
function isRole(r){return curUser().role===r;}
function userName(id){const u=(DB.users||[]).find(x=>x.id===id);return u?u.name:'\u2014';}
function userRole(id){const u=(DB.users||[]).find(x=>x.id===id);return u?u.role:'';}
function nextWIRef(){let mx=0;(DB.workItems||[]).forEach(w=>{const m=/WI-(\d+)/.exec(w.ref||'');if(m)mx=Math.max(mx,+m[1]);});return 'WI-'+String(mx+1).padStart(3,'0');}

/* ====================== SEED DATA ====================== */
function seed(){
  const model=defaultModel();
  const aml=model.categories[0],fr=model.categories[1];
  const mk=(arr,cat)=>{const o={};cat.factors.forEach((f,i)=>o[f.id]=arr[i]||0);return o;};
  const P=(segment,category,name,type,a,f)=>({id:uid('p'),segment,category,name,type,
    scores:{[aml.id]:mk(a,aml),[fr.id]:mk(f,fr)},notes:'',created:now(),modified:now()});
  const products=[
    P('Retail','Individual Accounts','Current Account','Product',[3,3,3,2,0,2,0,0,0,1,1,0,0,2,0,0,0],[2,2,1,1,1,1,2,1,1]),
    P('Retail','Individual Accounts','Saving Account','Product',[3,3,3,2,0,2,0,0,0,1,1,0,0,2,0,0,0],[2,2,2,1,1,2,2,1,1]),
    P('Retail','Individual Accounts','Safe Deposit Box','Product',[3,0,0,3,0,2,1,0,3,0,1,3,1,2,3,0,0],[0,0,1,2,0,1,0,0,2]),
    P('Retail','Credit Cards','Visa Classic','Product',[3,3,3,2,1,3,0,2,2,3,2,2,0,3,2,1,2],[2,2,3,1,1,1,3,3,2]),
    P('Retail','Credit Cards','Prepaid Cards','Product',[3,3,3,2,1,3,0,2,2,3,2,2,0,3,2,1,2],[2,2,1,1,1,1,2,1,2]),
    P('Retail','Money Transfer','Western Union (Mobile / Internet)','Product',[3,3,3,3,3,0,0,3,2,1,3,2,0,0,2,3,3],[2,3,2,2,1,0,3,2,1]),
    P('Retail','Alternative Channels','Mobile Banking','Service',[3,3,3,3,1,1,0,3,3,1,3,3,0,1,3,1,3],[2,3,3,2,1,2,3,2,1]),
    P('Retail','Alternative Channels','Instant Payments (RTP)','Service',[3,3,3,3,2,2,0,3,3,0,3,3,0,2,3,2,3],[2,3,3,2,1,2,2,2,1]),
    P('Retail','Alternative Channels','Internet Banking','Service',[3,3,3,3,1,1,0,3,3,1,3,3,0,1,3,1,3],[2,3,3,2,1,2,3,2,1]),
    P('Retail','Alternative Channels','e-Wallet','Product / Service',[3,2,3,3,2,1,0,3,3,1,3,3,0,1,3,2,3],[2,3,1,3,1,1,3,2,1]),
    P('Corporate','Corporate Accounts','Current Account','Product',[3,2,3,2,0,1,1,1,1,1,3,1,1,1,1,0,1],[1,2,1,1,1,1,2,1,2]),
    P('Corporate','Corporate Accounts','Point of Sale (POS)','Service',[1,2,3,3,3,0,0,3,1,1,3,1,0,0,1,3,3],[2,1,2,3,3,0,1,2,1]),
    P('Corporate','Alternative Channels','Corporate Online Banking','Service',[3,2,3,2,1,1,0,3,1,1,3,1,0,1,1,1,3],[2,3,3,2,1,2,3,2,1]),
    P('Trade Finance','Letters of Credit','Import LC','Product',[3,2,3,3,2,1,1,3,1,3,1,1,1,1,1,2,3],[1,1,2,2,2,1,0,2,2]),
    P('Trade Finance','Letters of Credit','Export LC','Product',[3,2,3,3,1,2,1,3,1,3,1,2,1,2,1,2,3],[1,1,2,2,2,1,0,2,2]),
    P('Treasury','Money Market','Money-Market Instruments','Product',[3,1,1,0,1,2,1,1,1,3,0,1,1,2,1,1,1],[1,0,2,3,0,0,0,1,3])
  ];

  // ---- Cash Deposits CRCA (finalised & diarised) ----
  const RR=(ref,riskType,description,regs,policies,L,I,cDesc,cComment,cRate,pL,pI,rec,owner,actions,finalRes)=>
    ({id:uid('r'),ref,riskType,description,regs,policies,likelihood:L,impact:I,controlsDesc:cDesc,controlsComment:cComment,
      controlRating:cRate,postLikelihood:pL,postImpact:pI,recommendation:rec,owner,actionsTaken:actions,finalResidual:finalRes});
  const QCB='QCB AML Law No. 4/2010, Art. 23 (KYC); CDD basic requirements 14.3. QCB Instructions.';
  const OPS='Operational procedures (Corporate / Remittance / Local-Intl). Operational circular.';
  const TYP='Compliance Manual \u2014 AML Typologies.';
  const crcaRisks=[
    RR('R-001','AML/CTF','Risk of not collecting source-of-funds documentation.',QCB,OPS,4,4,'Policy & procedural framework for collecting customer declaration.','Teller mandated to collect a declaration for cash deposits \u2265 55,000 QAR or equivalent. No system control prevents acceptance without a declaration.',3,4,3,'Implement a system-based control preventing acceptance of cash above the threshold without a declaration.','IT \u00b7 Business \u00b7 Compliance','Compliance receives a daily report for cash deposits exceeding 50,000 QAR; investigations are conducted.',2),
    RR('R-002','Operational','Risk of not archiving source-of-funds documents with the voucher to trace cash transactions.','Record-retention guidelines per AML Law. '+QCB,OPS+' Document archiving deployed.',3,5,'Declaration framework + archiving.','Tellers attest each transaction document and route it for archiving and retrieval.',4,2,2,'Not applicable.','N/A','N/A',2),
    RR('R-003','AML/CTF','Risk of not collecting ID copies for the individual depositing cash.',QCB,OPS,5,4,'Policy & procedural framework.','Teller mandated to collect the depositor\u2019s ID copy for all cash deposits.',4,2,2,'Not applicable.','N/A','N/A',2),
    RR('R-004','Sanctions','Risk of accepting third-party cash deposits from non-resident individuals.',QCB,OPS,4,5,'No clear policy/procedural guideline; no system control.','No guideline prevents tellers from accepting cash from non-resident individuals.',2,5,4,'Amend the framework to prevent acceptance from non-residents; mandate QID capture for all cash deposits via system control.','IT \u00b7 Business \u00b7 Compliance','Implemented: passport/ID copy taken; follow-up investigations performed against the daily cash report.',3),
    RR('R-005','Operational','Risk of not capturing cash-transaction type/nature on core banking.',QCB,'Operational procedures.',4,3,'Policy framework + system control.','Covered by operational procedures and a system control \u2014 if the cash code is not applied, the end-of-day tally is affected.',4,2,2,'Not applicable.','N/A','N/A',2),
    RR('R-006','AML/CTF','Risk of not monitoring large cash deposits.',QCB,TYP,5,4,'AML monitoring framework and reports.','Cash deposits monitored through dedicated typologies across all client risk sectors and channels; daily cash report adds a layer.',4,2,2,'Conduct periodic review and testing of the system control and IT infrastructure.','Compliance \u00b7 IT','N/A',2),
    RR('R-007','AML/CTF','Risk of not monitoring numerous small cash deposits (structuring / smurfing) to avoid detection.',QCB,TYP,5,4,'AML monitoring system.','Aggregated and structured cash deposits monitored via dedicated typologies across all sectors and channels.',4,2,2,'Conduct periodic review and testing of the system control and IT infrastructure.','Compliance \u00b7 IT','N/A',2),
    RR('R-008','AML/CTF','Risk of not monitoring ATM cash deposits used to avoid contact with bank officers.',QCB,TYP,4,3,'AML monitoring system.','Aggregated and structured cash deposits monitored via dedicated typologies across all sectors and channels.',4,2,2,'Conduct periodic review and testing of the system control and IT infrastructure.','Compliance \u00b7 IT','N/A',2),
    RR('R-009','AML/CTF','Risk of failing to obtain source of funds for cash deposits during on-boarding.',QCB,'Account-opening procedures. '+OPS,5,4,'Account-opening & declaration framework.','Teller mandated to collect a declaration for cash deposits \u2265 50,000 QAR at account opening. No system control prevents acceptance without it.',3,4,3,'Implement a system-based control preventing acceptance above the threshold without a declaration.','IT \u00b7 Business \u00b7 Compliance','Procedure amended to collect source-of-funds support, with red flags and periodic training.',2),
    RR('R-010','AML/CTF','Risk of failing to take additional documentation for frequent/suspicious cash deposits.',QCB,OPS,4,3,'No clear policy/procedural guideline; no system control.','No guideline requires tellers to request additional documentation for frequent or suspicious cash deposits.',2,5,4,'Amend the framework to mandate additional support; set a threshold with a system control.','IT \u00b7 Business \u00b7 Compliance','Procedure amended to collect source-of-funds support, with red flags and periodic training.',2),
    RR('R-011','Regulatory','Risk of failing to report suspicious cash deposits.',QCB,OPS+' Compliance Policy.',5,5,'Suspicious-reporting framework; mandatory training; system reporting tool.','AML policy mandates reporting; periodic training conducted; a reporting tool eases submission.',3,3,3,'Develop and publish a comprehensive bilingual UAR procedure guiding red-flag identification and reporting.','Business \u00b7 Compliance','Recommendation incorporated and successfully implemented.',2),
    RR('R-012','Fraud','Risk of failing to identify attempts to swap small for higher-denomination notes.',QCB,'Operational procedures.',4,3,'Periodic training; no dedicated procedure.','Front-line staff receive periodic red-flag training covering the stated scenarios.',3,3,3,'Develop and publish a comprehensive bilingual UAR procedure for red-flag identification.','Business \u00b7 Compliance','Red flags incorporated; periodic training and bulletin issued.',1),
    RR('R-013','AML/CTF','Failing to monitor structured cash payments toward credit-card balances in large sums.',QCB,'Operational procedures for credit cards.',4,5,'AML monitoring system.','Structured cash monitored via typologies; however card transactions are not hosted on core banking, so structured card payments are not monitored there.',3,4,3,'Establish system monitoring / supporting reports to alert structured cash payments toward credit cards.','Compliance \u00b7 IT','Daily/weekly/monthly reports generated to monitor high-value card payments; investigation procedures updated.',2),
    RR('R-014','AML/CTF','Risk of failing to identify large cash across multiple own-account suffixes inconsistent with activity.',QCB,TYP,4,3,'AML monitoring system.','Aggregated and structured cash deposits monitored via dedicated typologies across all sectors and channels.',4,2,2,'Conduct periodic review and testing of the system control and IT infrastructure.','Compliance \u00b7 IT','N/A',2),
    RR('R-015','AML/CTF','Risk of failing to identify large withdrawals from previously inactive or unusually-fed accounts.',QCB,TYP,4,3,'AML monitoring system.','Aggregated and structured cash deposits monitored via dedicated typologies across all sectors and channels.',4,2,2,'Conduct periodic review and testing of the system control and IT infrastructure.','Compliance \u00b7 IT','N/A',2),
    RR('R-016','AML/CTF','Risk of failing to identify customers paying/receiving regular large cash without legitimate source.',QCB,TYP,4,3,'AML monitoring system.','Aggregated and structured cash deposits monitored via dedicated typologies across all sectors and channels.',4,2,2,'Conduct periodic review and testing of the system control and IT infrastructure.','Compliance \u00b7 IT','N/A',2),
    RR('R-017','AML/CTF','Risk of failing to monitor/report multiple cash deposits from one person to many accounts.',QCB,OPS+' '+TYP,4,5,'No clear policy/procedural guideline; no system control.','No guideline prevents tellers from accepting multiple cash deposits from a single customer / third party.',2,5,4,'Amend the framework to prevent multiple cash deposits from one customer/third party; mandate QID capture via system control.','IT \u00b7 Business \u00b7 Compliance','Implemented: passport/ID copy taken; follow-up investigations performed against the daily cash report.',3)
  ];
  crcaRisks.forEach(r=>{r.evidence=r.evidence||[];});
  const t='2025-03-12T09:30:00.000Z';
  const crca={id:uid('c'),name:'Cash Deposits',scope:'Retail / Individual',assessor:'Compliance Unit',
    objective:'Assess the inherent and residual money-laundering and terrorist-financing risk arising from retail/individual cash-deposit activity, and the adequacy of mitigating controls.',
    status:'final',version:2,created:t,modified:'2025-06-18T11:05:00.000Z',finalizedAt:'2025-06-18T11:05:00.000Z',
    submittedBy:'u_comp',submittedAt:'2025-06-17T14:00:00.000Z',approvedBy:'u_mlro',approvedByName:'Sarah Al-Mansoori',
    risks:crcaRisks,
    history:[{version:1,at:t,by:'Compliance Unit',action:'Assessment created and 17 inherent risks scored.'},
      {version:2,at:'2025-06-17T14:00:00.000Z',by:'Compliance Unit',action:'Submitted to MLRO for approval.'},
      {version:2,at:'2025-06-18T11:05:00.000Z',by:'Sarah Al-Mansoori (MLRO)',action:'Approved; final ratings assigned; assessment finalised and diarised.'}]};

  const users=[
    {id:'u_mlro',name:'Sarah Al-Mansoori',username:'MLRO',password:'ML123',email:'mlro@bank.example',role:'MLRO',title:'MLRO',active:true,created:t,privileges:Object.assign({},ROLES.MLRO.priv)},
    {id:'u_dmlro',name:'Khalid Rahman',username:'DMLRO',password:'DL123',email:'dmlro@bank.example',role:'MLRO',title:'Deputy MLRO',active:true,created:t,privileges:Object.assign({},ROLES.MLRO.priv)},
    {id:'u_cmp1',name:'Omar Haddad',username:'CMP1',password:'CMP1123',email:'compliance1@bank.example',role:'Compliance',title:'Compliance Officer',active:true,created:t,privileges:Object.assign({},ROLES.Compliance.priv)},
    {id:'u_cmp2',name:'Aisha Noor',username:'CMP2',password:'CMP2123',email:'compliance2@bank.example',role:'Compliance',title:'Compliance Analyst',active:true,created:t,privileges:Object.assign({},ROLES.Compliance.priv)},
    {id:'u_bf1',name:'Layla Kareem',username:'BF1',password:'BF1123',email:'operations@bank.example',role:'Business',title:'Head of Branch Operations',active:true,created:t,privileges:Object.assign({},ROLES.Business.priv)},
    {id:'u_bf2',name:'Yousef Tarek',username:'BF2',password:'BF2123',email:'cards@bank.example',role:'Business',title:'Cards & Payments Lead',active:true,created:t,privileges:Object.assign({},ROLES.Business.priv)}
  ];
  const r004=crcaRisks.find(r=>r.ref==='R-004'), r011=crcaRisks.find(r=>r.ref==='R-011');
  const workItems=[
    {id:uid('w'),ref:'WI-001',crcaId:crca.id,riskId:r004.id,riskRef:'R-004',riskType:r004.riskType,riskTitle:r004.description,
      title:'Implement system control to block non-resident third-party cash deposits',
      description:'Configure the core-banking teller workflow to prevent acceptance of cash from non-resident individuals without QID capture, per R-004 recommendation.',
      assigneeId:'u_bf1',raisedById:'u_cmp1',priority:'High',dueDate:'2025-08-15',status:'in_progress',
      comments:[{id:uid('cm'),by:'u_cmp1',byName:'Omar Haddad',role:'Compliance',at:'2025-06-19T08:30:00.000Z',text:'Assigned for implementation. Please coordinate with IT on the teller screen control and confirm the QID capture field.'},
        {id:uid('cm'),by:'u_bf1',byName:'Layla Kareem',role:'Business',at:'2025-06-20T10:15:00.000Z',text:'IT change request raised (CR-2025-114). Targeting deployment to UAT next week.'}],
      evidence:[],created:'2025-06-19T08:30:00.000Z',modified:'2025-06-20T10:15:00.000Z',
      history:[{at:'2025-06-19T08:30:00.000Z',by:'Omar Haddad',action:'Work item created and assigned to Layla Kareem.'},{at:'2025-06-19T09:00:00.000Z',by:'Layla Kareem',action:'Acknowledged - moved to In progress.'}]},
    {id:uid('w'),ref:'WI-002',crcaId:crca.id,riskId:r011.id,riskRef:'R-011',riskType:r011.riskType,riskTitle:r011.description,
      title:'Publish bilingual UAR procedure for suspicious cash deposits',
      description:'Draft and publish a comprehensive English/Arabic unusual-activity-reporting procedure covering red-flag identification and escalation, per R-011 recommendation.',
      assigneeId:'u_bf1',raisedById:'u_cmp1',priority:'Medium',dueDate:'2025-09-30',status:'open',
      comments:[{id:uid('cm'),by:'u_cmp1',byName:'Omar Haddad',role:'Compliance',at:'2025-06-19T08:40:00.000Z',text:'Please prepare the first draft of the branch-facing procedure and attach for Compliance review.'}],
      evidence:[],created:'2025-06-19T08:40:00.000Z',modified:'2025-06-19T08:40:00.000Z',
      history:[{at:'2025-06-19T08:40:00.000Z',by:'Omar Haddad',action:'Work item created and assigned to Layla Kareem.'}]}
  ];

  // ---- risk models (multiple) ----
  const afcModel={id:'m_afc',name:'Standard AFC Model (AML/CTF + Fraud)',desc:'Two-lens inherent model: AML/CTF and Fraud.',categories:model.categories};
  const frCat=defaultModel().categories[1];frCat.weight=100;
  const fraudModel={id:'m_fraud',name:'Fraud-Only Rapid Screen',desc:'Single-lens model for a fast fraud-only assessment.',categories:[frCat]};
  products.forEach(p=>p.modelId='m_afc');

  return {meta:{institution:'Sample Bank',unit:'Compliance',assessor:'Compliance Office',period:'2025',riskAppetite:'Medium'},
    models:[afcModel,fraudModel], products, crcas:[crca], users, currentUserId:'u_mlro', workItems};
}

let DB = store.read() || seed();
migrate();
function migrate(){
  // multiple risk models
  if(DB.model&&!DB.models){DB.models=[{id:uid('m'),name:'Standard Model',desc:'',categories:DB.model.categories}];delete DB.model;}
  if(!DB.models||!DB.models.length){DB.models=[{id:uid('m'),name:'Standard Model',desc:'',categories:defaultModel().categories}];}
  DB.products.forEach(p=>{if(!p.modelId)p.modelId=DB.models[0].id;});
  // convert legacy products (aml[]/fraud[]) if present
  DB.products.forEach(p=>{if(!p.scores&&(p.aml||p.fraud)){const a=DB.models[0].categories[0],f=DB.models[0].categories[1];p.scores={};if(a){p.scores[a.id]={};a.factors.forEach((ff,i)=>p.scores[a.id][ff.id]=(p.aml&&p.aml[i])||0);}if(f){p.scores[f.id]={};f.factors.forEach((ff,i)=>p.scores[f.id][ff.id]=(p.fraud&&p.fraud[i])||0);}delete p.aml;delete p.fraud;}if(!p.scores)p.scores={};});
  DB.crcas.forEach(c=>c.risks.forEach(r=>{if(!r.riskType)r.riskType='AML/CTF';if(!r.evidence)r.evidence=[];}));
  // RBAC + workflow backfill
  if(!DB.users||!DB.users.length){DB.users=[{id:'u_mlro',name:'MLRO',username:'MLRO',password:'ML123',email:'',role:'MLRO',title:'MLRO',active:true,created:now(),privileges:Object.assign({},ROLES.MLRO.priv)}];}
  DB.users.forEach((u,i)=>{const base=ROLES[u.role]?ROLES[u.role].priv:ROLES.Business.priv;u.privileges=Object.assign({},base,u.privileges||{});if(!u.username)u.username=(u.role||'USER')+(i+1);if(!u.password)u.password='pass123';});
  if(!DB.currentUserId||!DB.users.find(u=>u.id===DB.currentUserId)){const a=DB.users.find(u=>u.role==='MLRO')||DB.users[0];DB.currentUserId=a.id;}
  if(!DB.workItems)DB.workItems=[];
}
function save(){store.write(DB);}
function resetDemo(){DB=seed();save();go('home');toast('Demo data restored','ok');}

/* ====================== UI utilities ====================== */
const $=s=>document.querySelector(s);
const app=()=>$('#app');
/* ====================== i18n engine ====================== */
const SEN='\u0001', SEN2='\u0002';
let LANG=(function(){try{return localStorage.getItem('crau_lang')||'en';}catch(e){return 'en';}})();
function isAr(){return LANG==='ar';}
function setLang(l){if(l===LANG)return;LANG=l;try{localStorage.setItem('crau_lang',l);}catch(e){}applyLang();render();}
function toggleLang(){setLang(LANG==='ar'?'en':'ar');}
function esc(s){s=(s==null?'':String(s)).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));return isAr()?(SEN+s+SEN2):s;}
const AR={
"Home":"الرئيسية","Back":"رجوع","Register":"السجل","Save":"حفظ","Save changes":"حفظ التغييرات","Cancel":"إلغاء","Delete":"حذف","Edit":"تعديل","View":"عرض","Close":"إغلاق","Create":"إنشاء","Save & re-open":"حفظ وإعادة فتح",
"Export Excel":"تصدير إكسل","CSV":"CSV","Print / Save PDF":"طباعة / حفظ PDF","Generate report":"إنشاء تقرير","Sign in":"تسجيل الدخول","Sign out":"تسجيل الخروج","Account":"الحساب","Manage users":"إدارة المستخدمين","Users":"المستخدمون","Data":"البيانات",
"Normalise to 100%":"التسوية إلى 100٪","Normalise":"تسوية","Rename":"إعادة تسمية","Add factor":"إضافة عامل","Add category":"إضافة فئة","New model":"نموذج جديد","Delete model":"حذف النموذج","Add user":"إضافة مستخدم","Add product / service":"إضافة منتج / خدمة","New assessment":"تقييم جديد","Add risk":"إضافة خطر",
"History":"السجل الزمني","Report":"التقرير","Details":"التفاصيل","Re-open":"إعادة فتح","Submit for approval":"تقديم للاعتماد","Approve & finalise":"الاعتماد والإنهاء","Finalise & diarise":"الإنهاء والتوثيق","Amend":"تعديل","Reassign":"إعادة تعيين","Risk model":"نموذج المخاطر","Risk models":"نماذج المخاطر",
"Go to CRCA Register":"الذهاب إلى سجل CRCA","Post comment":"نشر تعليق","Attach document":"إرفاق مستند","Click to attach a document":"انقر لإرفاق مستند","Start work":"بدء العمل","Submit to Compliance":"تقديم إلى الالتزام","Return to assignee":"الإرجاع إلى المكلّف","Recommend closure":"التوصية بالإغلاق","Approve closure":"اعتماد الإغلاق","Send back":"إعادة","Create & assign":"إنشاء وتعيين","Create user":"إنشاء مستخدم","Reassign":"إعادة تعيين",
"Product & Service Risk":"مخاطر المنتجات والخدمات","CRCA Register":"سجل CRCA","Risk Mitigation Register":"سجل معالجة المخاطر","View assessment":"عرض التقييم",
"Inherent Risk · Control Assurance · Reporting":"المخاطر الكامنة · ضمان الضوابط · إعداد التقارير","A single universe for your compliance risk assessments.":"عالم واحد لتقييمات مخاطر الالتزام لديك.","Open an assessment":"افتح تقييماً","Methodology":"المنهجية","Portfolio risk snapshot":"لمحة عن مخاطر المحفظة","Control assurance snapshot":"لمحة عن ضمان الضوابط","Products & services":"المنتجات والخدمات","High inherent risk":"مخاطر كامنة عالية",
"Product & Service Risk Assessment":"تقييم مخاطر المنتجات والخدمات","Compliance Risk & Control Assessment":"تقييم مخاطر الالتزام والضوابط","Compliance Risk & Control Assessment (CRCA)":"تقييم مخاطر الالتزام والضوابط",
"Module 01 · Inherent Risk":"الوحدة 01 · المخاطر الكامنة","Module 02 · Control Assurance":"الوحدة 02 · ضمان الضوابط","Module 03 · Mitigation Workflow":"الوحدة 03 · سير معالجة المخاطر","Module 01 · Configuration":"الوحدة 01 · الإعداد","Administration":"الإدارة","Board & Committee Reporting":"تقارير المجلس واللجان","Control Assurance Report":"تقرير ضمان الضوابط",
"01 · INHERENT":"01 · كامنة","02 · CONTROLS":"02 · ضوابط","03 · MITIGATION":"03 · معالجة",
"Inherent Risk Models":"نماذج المخاطر الكامنة","Inherent Risk Model":"نموذج المخاطر الكامنة","Composite category weights":"أوزان الفئات المركّبة","Risk models":"نماذج المخاطر","Users & access":"المستخدمون والصلاحيات","Sign in":"تسجيل الدخول",
"User ID":"معرّف المستخدم","Password":"كلمة المرور","Reset password":"إعادة تعيين كلمة المرور","Full name":"الاسم الكامل","Job title":"المسمى الوظيفي","Email":"البريد الإلكتروني","Role":"الدور","Privileges":"الصلاحيات","Status":"الحالة","Active (can sign in)":"نشِط (يمكنه تسجيل الدخول)",
"Segment":"القطاع","Category":"الفئة","Type":"النوع","Composite":"المركّب","Rating":"التصنيف","Product / Service":"المنتج / الخدمة","Product / service name":"اسم المنتج / الخدمة","Assessor notes":"ملاحظات المُقيِّم","Description":"الوصف","Priority":"الأولوية","Due date":"تاريخ الاستحقاق","Assign to":"تعيين إلى","Assigned to":"معيّن إلى","Raised by":"رفعه","Due":"الاستحقاق","Updated":"آخر تحديث","Activity":"النشاط","Work item":"بند عمل","Linked risk":"الخطر المرتبط","Required action":"الإجراء المطلوب",
"Ref":"المرجع","Risk type":"نوع الخطر","Risk description":"وصف الخطر","Control":"الضابط","Risk & control register":"سجل المخاطر والضوابط","Risks assessed":"المخاطر المُقيّمة","Inherent · High":"كامنة · عالية","Residual · High":"متبقية · عالية","Control uplift":"تحسّن الضوابط","high cleared":"عالية تمت معالجتها",
"Low":"منخفض","Medium":"متوسط","High":"مرتفع","Draft":"مسودة","Submitted for approval":"مُقدَّم للاعتماد","Submitted":"مُقدَّم","Finalised":"مُعتمد","Open":"مفتوح","In progress":"قيد التنفيذ","With Compliance":"لدى الالتزام","Pending closure":"بانتظار الإغلاق","Closed":"مغلق","Active":"نشِط","Disabled":"معطّل",
"MLRO/DMLRO":"MLRO/DMLRO","Compliance":"الالتزام","Business/Function":"الأعمال/الوظيفة","MLRO / DMLRO":"MLRO / DMLRO","Business / Function":"الأعمال / الوظيفة",
"AML/CTF":"غسل الأموال/تمويل الإرهاب","Sanctions":"العقوبات","Fraud":"الاحتيال","Regulatory":"تنظيمي","Operational":"تشغيلي","Others":"أخرى",
"Executive summary":"الملخص التنفيذي","Prepared for the Risk & Compliance Committee":"أُعدّ للجنة المخاطر والالتزام","Risk distribution":"توزيع المخاطر","Composite rating":"التصنيف المركّب","By risk model":"حسب نموذج المخاطر","By risk category":"حسب فئة المخاطر","Inherent risk ranking":"ترتيب المخاطر الكامنة","Segment heat profile":"خريطة حرارة القطاعات","Full inherent risk register":"سجل المخاطر الكامنة الكامل","Risk type breakdown":"تفصيل أنواع المخاطر","Remediation tracker":"متتبّع المعالجة","Full risk & control register":"سجل المخاطر والضوابط الكامل","Inherent vs residual heat map":"خريطة حرارة كامنة مقابل متبقية","Risk migration & profile":"انتقال المخاطر والملف","Assessment sign-off":"اعتماد التقييم","Objective":"الهدف","Objective & scope":"الهدف والنطاق",
"Prepared by":"أعدّه","Submitted for approval":"مُقدَّم للاعتماد","Approved by (MLRO / DMLRO)":"اعتمده (MLRO / DMLRO)","Approved by":"اعتمده","Period":"الفترة","Items":"العناصر","Risk appetite":"تقبّل المخاطر","Generated":"تاريخ الإصدار","Scope":"النطاق","Assessor":"المُقيِّم","Risks":"المخاطر","Avg composite":"متوسط المركّب","Avg rating":"متوسط التصنيف","High-risk":"عالية الخطورة","Concentration":"التركّز","Inherent":"كامنة","Residual":"متبقية",
"Inh.":"كامن","Resid.":"متبقي","Post-rem.":"بعد المعالجة","Recommendation":"التوصية","Owner":"المالك","L":"الاحتمال","I":"الأثر",
"Total work items":"إجمالي بنود العمل","High priority open":"عالية الأولوية مفتوحة","Overdue":"متأخرة","Discussion & activity":"النقاش والنشاط","Available actions":"الإجراءات المتاحة","Evidence & documents":"الأدلة والمستندات","Audit trail":"سِجل التدقيق","Evidence & supporting documents":"الأدلة والمستندات الداعمة","No documents attached.":"لا توجد مستندات مرفقة.","Add a comment…":"أضف تعليقاً…","No comments yet.":"لا توجد تعليقات بعد.","Download":"تنزيل","Remove":"إزالة",
"Current controls":"الضوابط الحالية","Assessment of controls":"تقييم الضوابط","Control rating":"تصنيف الضابط","Likelihood (post-control)":"الاحتمال (بعد الضابط)","Impact (post-control)":"الأثر (بعد الضابط)","Residual rating":"التصنيف المتبقي","Inherent rating":"التصنيف الكامن","Likelihood":"الاحتمال","Impact":"الأثر","Compliance recommendation":"توصية الالتزام","Action owner":"مالك الإجراء","Post-remediation residual":"المتبقي بعد المعالجة","Actions taken":"الإجراءات المتخذة","Regulatory requirements":"المتطلبات التنظيمية","Relevant policies & procedures":"السياسات والإجراءات ذات الصلة",
"Engagement settings":"إعدادات المهمة","Institution name":"اسم المؤسسة","Unit / function":"الوحدة / الوظيفة","Assessor / preparer":"المُقيِّم / المُعدّ","Reporting period":"فترة التقرير","Backup & restore":"النسخ الاحتياطي والاستعادة","Export full backup (JSON)":"تصدير نسخة كاملة (JSON)","Import backup (JSON)":"استيراد نسخة (JSON)","Restore demo data":"استعادة بيانات العرض","Clear everything":"مسح كل شيء",
"Search products, services, categories…":"ابحث في المنتجات والخدمات والفئات…","Search work items, risks, assignees…":"ابحث في بنود العمل والمخاطر والمكلّفين…","All segments":"كل القطاعات","All models":"كل النماذج","All statuses":"كل الحالات","Assigned to me":"المعيّنة إليّ","All work items":"كل بنود العمل",
"Code":"الرمز","Factor":"العامل","Scale":"المقياس","Weight":"الوزن","Composite category weights":"أوزان الفئات المركّبة","Risk model":"نموذج المخاطر","Create mitigation work item":"إنشاء بند معالجة","Amend work item":"تعديل بند العمل","Reassign work item":"إعادة تعيين بند العمل","Description / required action":"الوصف / الإجراء المطلوب",
"New product / service":"منتج / خدمة جديدة","Edit product / service":"تعديل منتج / خدمة","View product / service":"عرض منتج / خدمة","New user":"مستخدم جديد","Edit user":"تعديل مستخدم","New risk category":"فئة خطر جديدة","Rename risk category":"إعادة تسمية فئة الخطر","New risk model":"نموذج مخاطر جديد","Rename risk model":"إعادة تسمية نموذج المخاطر","Category name":"اسم الفئة","Model name":"اسم النموذج","Create assessment":"إنشاء تقييم","Edit assessment details":"تعديل تفاصيل التقييم","Audit trail":"سِجل التدقيق",
"Strictly private & confidential":"سري للغاية وخاص","Compliance Risk Assessment Universe":"عالم تقييم مخاطر الالتزام","Welcome,":"مرحباً،","No products match":"لا توجد منتجات مطابقة","No work items":"لا توجد بنود عمل","No risks captured":"لم تُسجَّل مخاطر","No assessments yet":"لا توجد تقييمات بعد","No categories in this model":"لا توجد فئات في هذا النموذج",
"Read-only for your role":"للعرض فقط حسب دورك","Awaiting MLRO / DMLRO approval":"بانتظار اعتماد MLRO / DMLRO","Final ratings are locked.":"التصنيفات النهائية مقفلة.","Approved & finalised by":"اعتمده وأنهاه","Submitted by":"قدّمه","Reset password":"إعادة تعيين كلمة المرور",
"Resolve & route":"حلّ ووجّه","weighted":"موزون","of composite":"من المركّب","% of composite":"٪ من المركّب"
,"Enter your user ID and password to continue.":"أدخل معرّف المستخدم وكلمة المرور للمتابعة.","Compliance Risk":"مخاطر الالتزام","Assessment Universe":"عالم التقييم","Invalid user ID or password.":"معرّف المستخدم أو كلمة المرور غير صحيحة.","This account is disabled. Contact your administrator.":"هذا الحساب معطّل. تواصل مع المسؤول.","Inherent Risk Assessment":"تقييم المخاطر الكامنة","Inherent Risk Assessment Report":"تقرير تقييم المخاطر الكامنة","Products & Services — Inherent Risk":"المنتجات والخدمات — المخاطر الكامنة","Inherent Risk Register":"سجل المخاطر الكامنة","Risk & control register":"سجل المخاطر والضوابط","Before controls":"قبل الضوابط","After controls":"بعد الضوابط","Count by band":"العدد حسب الفئة","Rating distribution":"توزيع التصنيف","Control effectiveness":"فعالية الضوابط","Each line is one risk (1–5 scale)":"كل خط يمثّل خطراً (مقياس 1–5)","Inherent → residual":"كامنة ← متبقية","weighted":"موزون","of composite":"من المركّب","No data":"لا توجد بيانات","Loading":"جارٍ التحميل","Composite = weighted blend of categories":"المركّب = مزيج موزون من الفئات","Composite = weighted blend of this model\u2019s categories":"المركّب = مزيج موزون من فئات هذا النموذج","Add to register":"إضافة إلى السجل","Create & open":"إنشاء وفتح","Awaiting MLRO / DMLRO approval":"بانتظار اعتماد MLRO / DMLRO","Locked during approval":"مقفل أثناء الاعتماد","Finalised — re-open to amend":"مُعتمد — أعد الفتح للتعديل"};
function deEnt(s){return s.replace(/&amp;/g,'&').replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&quot;/g,'"');}
function trPhrase(txt){const m=txt.match(/^(\s*)([\s\S]*?)(\s*)$/);if(!m[2])return txt;const v=AR[deEnt(m[2])];return v!=null?(m[1]+v+m[3]):txt;}
function trRun(run){if(run.indexOf(SEN)<0)return trPhrase(run);let out='',last=0,mm;const re=new RegExp(SEN+'[\\s\\S]*?'+SEN2,'g');while((mm=re.exec(run))){out+=trPhrase(run.slice(last,mm.index))+mm[0];last=mm.index+mm[0].length;}return out+trPhrase(run.slice(last));}
function stripSen(s){return s.split(SEN).join('').split(SEN2).join('');}
function localizeHTML(html){if(!isAr())return stripSen(html);html=html.replace(/>([^<]+)</g,(_,t)=>'>'+trRun(t)+'<');html=html.replace(/\b(placeholder|title|aria-label)="([^"]*)"/g,(m,a,v)=>a+'="'+stripSen(trRun(v))+'"');return stripSen(html);}
function Lz(strings){let h='';for(let i=0;i<strings.length;i++){h+=strings[i];if(i+1<arguments.length){const v=arguments[i+1];h+=(v==null?'':v);}}return localizeHTML(h);}
function LzStr(html){return localizeHTML(html==null?'':String(html));}
function L(s){return isAr()&&AR[s]!=null?AR[s]:s;}
function applyLang(){try{const h=document.documentElement;h.lang=LANG;h.dir=isAr()?'rtl':'ltr';}catch(e){}applyChrome();}
function applyChrome(){
  const navMap={home:'Home',ps:'Product & Service Risk',crca:'CRCA Register',mitig:'Risk Mitigation Register'};
  document.querySelectorAll('#nav button').forEach(b=>{const k=navMap[b.dataset.view];if(k)b.textContent=L(k);});
  const set=(id,txt)=>{const e=document.getElementById(id);if(e)e.textContent=L(txt);};
  set('usersLbl','Users');set('dataLbl','Data');
  const bn=document.getElementById('brandName');if(bn)bn.innerHTML=isAr()?'عالم تقييم<small>مخاطر الالتزام</small>':'Compliance Risk<small>Assessment Universe</small>';
  document.querySelectorAll('.lang-tog button,.login-lang button').forEach(b=>b.classList.toggle('on',b.dataset.lang===LANG));
}
function toast(msg,kind=''){const w=$('#toasts');if(!w)return;const t=document.createElement('div');t.className='toast '+kind;t.textContent=L(msg);w.appendChild(t);setTimeout(()=>{t.style.opacity='0';t.style.transition='.3s';setTimeout(()=>t.remove(),300);},2400);}
const RAGC={Low:'#157A56',Medium:'#C2860C',High:'#BA382C'};
const RAGBG={Low:'#E2F1EB',Medium:'#FAEFD7',High:'#F7E2DF'};
function ragBadge(r){return `<span class="rag ${r}">${r}</span>`;}
function modal(html){$('#modalRoot').innerHTML=LzStr(`<div class="scrim" onclick="if(event.target===this)closeModal()">${html}</div>`);document.body.style.overflow='hidden';}
function closeModal(){$('#modalRoot').innerHTML='';document.body.style.overflow='';}
function confirmModal(title,body,cta,fn,kind){window.__cf=fn;modal(`<div class="modal" style="max-width:460px" onclick="event.stopPropagation()">
  <div class="modal-head"><h3>${title}</h3><button class="x-btn" onclick="closeModal()">\u00d7</button></div>
  <div class="modal-body"><p style="margin:0;color:var(--text);line-height:1.6">${body}</p></div>
  <div class="modal-foot"><span></span><div style="display:flex;gap:9px"><button class="btn ghost" onclick="closeModal()">Cancel</button>
  <button class="btn ${kind||'primary'}" onclick="(window.__cf&&window.__cf())">${cta}</button></div></div></div>`);}
function emptyState(t,p,action){return `<div class="card"><div class="empty">
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M9 12h6M9 16h6M9 8h6M5 3h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z"/></svg>
  <h3>${t}</h3><p>${p}</p>${action||''}</div></div>`;}
function download(name,content,type){const b=new Blob([content],{type});const u=URL.createObjectURL(b);const a=document.createElement('a');a.href=u;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(u),1000);}
function stamp(){const d=new Date();return d.getFullYear()+String(d.getMonth()+1).padStart(2,'0')+String(d.getDate()).padStart(2,'0')+'_'+String(d.getHours()).padStart(2,'0')+String(d.getMinutes()).padStart(2,'0');}
function csvCell(v){v=String(v==null?'':v);return /[",\n]/.test(v)?'"'+v.replace(/"/g,'""')+'"':v;}

/* ====================== SVG charts ====================== */
function donut(data,opts={}){
  const size=opts.size||168,R=size/2,cx=R,cy=R,thick=opts.thick||26,rad=R-thick/2-2;
  const total=data.reduce((s,d)=>s+d.value,0)||1;let a=-Math.PI/2,seg='';
  data.forEach(d=>{const frac=d.value/total,a2=a+frac*Math.PI*2;if(d.value>0){const large=frac>0.5?1:0;
    const x1=cx+rad*Math.cos(a),y1=cy+rad*Math.sin(a),x2=cx+rad*Math.cos(a2),y2=cy+rad*Math.sin(a2);
    seg+=`<path d="M${x1.toFixed(2)} ${y1.toFixed(2)} A${rad} ${rad} 0 ${large} 1 ${x2.toFixed(2)} ${y2.toFixed(2)}" fill="none" stroke="${d.color}" stroke-width="${thick}"/>`;}a=a2;});
  return `<svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}">
    <circle cx="${cx}" cy="${cy}" r="${rad}" fill="none" stroke="#EAEFF4" stroke-width="${thick}"/>${seg}
    <text x="${cx}" y="${cy-2}" text-anchor="middle" font-family="'Plex Serif',serif" font-size="30" fill="#101F2C">${opts.center!=null?opts.center:total}</text>
    <text x="${cx}" y="${cy+16}" text-anchor="middle" font-size="9.5" letter-spacing="1" fill="#8493A2">${esc(opts.centerLabel||'TOTAL')}</text></svg>`;
}
function hbars(items,opts={}){
  const max=opts.max||3,rowH=30,pad=4,w=opts.w||440,labelW=opts.labelW||176,barW=w-labelW-58,h=items.length*rowH+pad*2;
  let rows='';items.forEach((it,i)=>{const y=pad+i*rowH+rowH/2,len=Math.max(2,(it.value/max)*barW),col=RAGC[it.rating]||'#1A3A57';
    rows+=`<text x="0" y="${y+4}" font-size="11.5" fill="#101F2C" font-weight="600">${esc(clip(it.label,26))}</text>
      <rect x="${labelW}" y="${y-8}" width="${barW}" height="16" rx="4" fill="#EAEFF4"/>
      <rect x="${labelW}" y="${y-8}" width="${len.toFixed(1)}" height="16" rx="4" fill="${col}"/>
      <text x="${labelW+barW+8}" y="${y+4}" font-size="11.5" font-family="'Plex Mono',monospace" fill="#101F2C" font-weight="500">${fmt(it.value)}</text>`;});
  return `<svg viewBox="0 0 ${w} ${h}" width="100%" height="${h}">${rows}</svg>`;
}
function heat5(matrix){
  const cell=(L,I)=>{const v=(L+I)/2;return v>=4?'#BA382C':v<=2?'#157A56':'#C2860C';};
  let rows='';for(let I=5;I>=1;I--){let tds=`<td class="axis">${I}</td>`;for(let L=1;L<=5;L++){const c=(matrix[I]&&matrix[I][L])||0;tds+=`<td class="hcell" style="background:${cell(L,I)}">${c>0?'<b>'+c+'</b>':''}</td>`;}rows+=`<tr>${tds}</tr>`;}
  let foot='<tr><td class="corner"></td>';for(let L=1;L<=5;L++)foot+=`<td class="axis">${L}</td>`;foot+='</tr>';
  return `<div style="display:flex;gap:8px;align-items:center">
    <div class="heat-axis-label" style="writing-mode:vertical-rl;transform:rotate(180deg)">Impact</div>
    <div><table class="heat">${rows}${foot}</table><div class="heat-axis-label" style="text-align:center;margin-top:5px">Likelihood</div></div></div>`;
}
function migrate2(pairs,opts={}){
  const w=opts.w||440,leftX=150,rightX=w-40,top=18,h=opts.h||230,scaleY=v=>{const t=(5-v)/4;return top+t*(h-40);};
  let lines='';pairs.forEach(p=>{const y1=scaleY(p.from),y2=scaleY(p.to);
    const c1=p.from>=4?'#BA382C':p.from<=2?'#157A56':'#C2860C',c2=p.to>=4?'#BA382C':p.to<=2?'#157A56':'#C2860C';
    lines+=`<path d="M${leftX} ${y1.toFixed(1)} C${leftX+60} ${y1.toFixed(1)}, ${rightX-60} ${y2.toFixed(1)}, ${rightX} ${y2.toFixed(1)}" fill="none" stroke="#C7D2DC" stroke-width="1.4" opacity=".75"/>
      <circle cx="${leftX}" cy="${y1.toFixed(1)}" r="4" fill="${c1}"/><circle cx="${rightX}" cy="${y2.toFixed(1)}" r="4" fill="${c2}"/>`;});
  let axis='';for(let v=5;v>=1;v--){const y=scaleY(v);axis+=`<text x="${leftX-12}" y="${y+3}" text-anchor="end" font-size="9" fill="#8493A2">${v}</text><text x="${rightX+12}" y="${y+3}" font-size="9" fill="#8493A2">${v}</text><line x1="${leftX}" y1="${y}" x2="${rightX}" y2="${y}" stroke="#EFF3F7"/>`;}
  return `<svg viewBox="0 0 ${w} ${h}" width="100%" height="${h}">${axis}${lines}
    <text x="${leftX}" y="${h-6}" text-anchor="middle" font-size="10" fill="#566676" font-weight="700">INHERENT</text>
    <text x="${rightX}" y="${h-6}" text-anchor="middle" font-size="10" fill="#566676" font-weight="700">RESIDUAL</text></svg>`;
}
function ragBar(counts){const total=counts.Low+counts.Medium+counts.High||1;const seg=k=>counts[k]/total*100;
  return `<div style="display:flex;height:14px;border-radius:7px;overflow:hidden;border:1px solid var(--line)">
    ${counts.Low?`<div style="width:${seg('Low')}%;background:${RAGC.Low}"></div>`:''}
    ${counts.Medium?`<div style="width:${seg('Medium')}%;background:${RAGC.Medium}"></div>`:''}
    ${counts.High?`<div style="width:${seg('High')}%;background:${RAGC.High}"></div>`:''}</div>`;}
function ragLegend(){return `<div class="legend"><span><i style="background:${RAGC.Low}"></i>Low</span><span><i style="background:${RAGC.Medium}"></i>Medium</span><span><i style="background:${RAGC.High}"></i>High</span></div>`;}
function ragRow(r,n,tot){const pct=tot?Math.round(n/tot*100):0;return `<div style="display:flex;align-items:center;gap:9px;margin-bottom:8px">
  <span class="rag ${r}" style="min-width:74px">${r}</span>
  <div style="flex:1;height:7px;background:var(--line-2);border-radius:4px;overflow:hidden"><div style="height:100%;width:${pct}%;background:${RAGC[r]}"></div></div>
  <span class="mono" style="font-size:12px;color:var(--muted);min-width:46px;text-align:right">${n} \u00b7 ${pct}%</span></div>`;}
function miniSeg(c){const t=c.Low+c.Medium+c.High||1;return `<i style="width:${c.Low/t*100}%;background:${RAGC.Low}"></i><i style="width:${c.Medium/t*100}%;background:${RAGC.Medium}"></i><i style="width:${c.High/t*100}%;background:${RAGC.High}"></i>`;}

/* ====================== animated background (risk constellation) ====================== */
function Constellation(canvas,opts){
  const ctx=canvas.getContext&&canvas.getContext('2d');if(!ctx)return {stop(){}};
  let W,H,nodes=[],raf,running=true;
  const N=opts.count, pal=opts.palette, link=opts.link, base=opts.base;
  const rag=['#157A56','#C2860C','#BA382C'];
  function resize(){const r=canvas.getBoundingClientRect();W=canvas.width=r.width*devicePixelRatio;H=canvas.height=r.height*devicePixelRatio;ctx.setTransform(devicePixelRatio,0,0,devicePixelRatio,0,0);W=r.width;H=r.height;init();}
  function init(){nodes=[];for(let i=0;i<N;i++){const isRag=Math.random()<opts.ragFrac;nodes.push({x:Math.random()*W,y:Math.random()*H,vx:(Math.random()-.5)*opts.speed,vy:(Math.random()-.5)*opts.speed,r:1.1+Math.random()*1.9,c:isRag?rag[(Math.random()*3)|0]:base,rag:isRag,ph:Math.random()*Math.PI*2});}}
  function step(t){if(!running)return;ctx.clearRect(0,0,W,H);
    for(let i=0;i<nodes.length;i++){const a=nodes[i];a.x+=a.vx;a.y+=a.vy;if(a.x<0||a.x>W)a.vx*=-1;if(a.y<0||a.y>H)a.vy*=-1;
      for(let j=i+1;j<nodes.length;j++){const b=nodes[j],dx=a.x-b.x,dy=a.y-b.y,d=Math.hypot(dx,dy);if(d<opts.linkDist){ctx.strokeStyle=link;ctx.globalAlpha=(1-d/opts.linkDist)*opts.linkAlpha;ctx.lineWidth=.6;ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);ctx.stroke();}}}
    ctx.globalAlpha=1;
    nodes.forEach(n=>{const pulse=n.rag?(.6+.4*Math.sin(t/700+n.ph)):1;ctx.globalAlpha=opts.nodeAlpha*pulse;ctx.fillStyle=n.c;ctx.beginPath();ctx.arc(n.x,n.y,n.r*(n.rag?1.5:1),0,Math.PI*2);ctx.fill();if(n.rag){ctx.globalAlpha=.10*pulse;ctx.beginPath();ctx.arc(n.x,n.y,n.r*5,0,Math.PI*2);ctx.fill();}});
    ctx.globalAlpha=1;raf=requestAnimationFrame(step);}
  resize();raf=requestAnimationFrame(step);
  window.addEventListener('resize',()=>{cancelAnimationFrame(raf);resize();raf=requestAnimationFrame(step);});
  document.addEventListener('visibilitychange',()=>{running=!document.hidden;if(running){raf=requestAnimationFrame(step);}});
  return {stop(){running=false;cancelAnimationFrame(raf);}};
}
let _bg=null,_hero=null;
function startBackground(){
  if(window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches)return;
  const c=$('#bgfx');if(c&&!_bg){_bg=Constellation(c,{count:34,base:'#1A3A57',link:'#1A3A57',linkDist:150,linkAlpha:.14,nodeAlpha:.30,speed:.18,ragFrac:.22,palette:null});}
}
function startHero(){
  if(window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches)return;
  const c=$('#heroCanvas');if(c){if(_hero)_hero.stop();_hero=Constellation(c,{count:46,base:'#9FB6CC',link:'#BE9B47',linkDist:128,linkAlpha:.30,nodeAlpha:.8,speed:.28,ragFrac:.28,palette:null});}
}

/* ====================== icons ====================== */
function ic(p,sw){return `<svg viewBox="0 0 24 24" width="1em" height="1em" style="vertical-align:-0.13em" fill="none" stroke="currentColor" stroke-width="${sw||2}" stroke-linecap="round" stroke-linejoin="round">${p}</svg>`;}
function plus(){return ic('<path d="M12 5v14M5 12h14"/>');}
function pencil(){return ic('<path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/>');}
function trash(){return ic('<path d="M3 6h18M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6M10 11v6M14 11v6M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>');}
function back(){return ic('<path d="M19 12H5M11 18l-6-6 6-6"/>');}
function chev(){return ic('<path d="M9 18l6-6-6-6"/>',2.2);}
function srch(){return ic('<circle cx="11" cy="11" r="7"/><path d="M21 21l-4-4"/>');}
function copyIcon(){return ic('<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>');}
function repIcon(){return ic('<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h2v5H8zM14 11h2v7h-2z"/>');}
function printIcon(){return ic('<path d="M6 9V2h12v7M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2M6 14h12v8H6z"/>');}
function csvIcon(){return ic('<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/>');}
function importIcon(){return ic('<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12"/>');}
function refreshIcon(){return ic('<path d="M23 4v6h-6M1 20v-6h6"/><path d="M3.5 9a9 9 0 0 1 14.9-3.4L23 10M1 14l4.6 4.4A9 9 0 0 0 20.5 15"/>');}
function checkIcon(){return ic('<path d="M20 6L9 17l-5-5"/>',2.2);}
function lockIcon(){return ic('<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>');}
function unlockIcon(){return ic('<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/>');}
function histIcon(){return ic('<path d="M3 3v5h5"/><path d="M3.05 13A9 9 0 1 0 6 5.3L3 8"/><path d="M12 7v5l4 2"/>');}
function eyeIcon(){return ic('<path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7-11-7-11-7z"/><circle cx="12" cy="12" r="3"/>');}
function slidersIcon(){return ic('<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6"/>');}

/* ====================== ROUTER ====================== */
let VIEW={name:'home'};
function go(name,arg){VIEW={name,arg};render();window.scrollTo(0,0);}
function setNav(){document.querySelectorAll('#nav button').forEach(b=>{const v=b.dataset.view;b.classList.toggle('active',(v===VIEW.name)||(v==='ps'&&(VIEW.name==='ps'||VIEW.name==='psReport'||VIEW.name==='model'))||(v==='crca'&&VIEW.name.startsWith('crca'))||(v==='mitig'&&VIEW.name.startsWith('mitig')));});}
function setInst(){const e=$('#instChip');if(e)e.innerHTML=Lz`<div><b>${esc(DB.meta.institution||'Institution')}</b><span>${esc(DB.meta.unit||'')} \u00b7 FY ${esc(DB.meta.period||'')}</span></div>`;
  const u=$('#userChip');if(u){const cu=curUser();const open=(DB.workItems||[]).filter(w=>w.status!=='closed'&&((isRole('Business')&&w.assigneeId===cu.id)||!isRole('Business'))).length;
    u.innerHTML=Lz`<button class="user-chip" onclick="userMenu()"><span class="ua">${esc((cu.name||'?').slice(0,1))}</span><span class="ut"><b>${esc(cu.name)}</b><small>${esc(ROLES[cu.role]?ROLES[cu.role].short:cu.role)}</small></span>${chev()}</button>`;}
  const ub=$('#usersBtn');if(ub)ub.style.display=can('manageUsers')?'inline-flex':'none';}
let AUTHED=false;
function render(){
  applyLang();
  document.body.classList.toggle('pre-auth',!AUTHED);
  if(!AUTHED){renderLogin();applyLang();return;}
  setInst();setNav();
  const v=VIEW.name;
  if(v==='home'){renderHome();startBackground();startHero();}
  else if(v==='ps')renderPS();
  else if(v==='model')renderModel();
  else if(v==='psReport')renderPSReport();
  else if(v==='crca')renderCRCAList();
  else if(v==='crcaDetail')renderCRCADetail(VIEW.arg);
  else if(v==='crcaReport')renderCRCAReport(VIEW.arg);
  else if(v==='mitig')renderMitig();
  else if(v==='mitigDetail')renderWIDetail(VIEW.arg);
  else if(v==='users')renderUsers();
  else renderHome();
  applyLang();
}
function renderLogin(){
  app().innerHTML=Lz`
  <div class="login-wrap">
    <canvas id="loginCanvas"></canvas>
    <div class="login-lang"><button onclick="toggleLang()">${LANG==='ar'?'English':'العربية'}</button></div>
    <div class="login-card">
      <div class="login-brand">
        <svg width="46" height="46" viewBox="0 0 36 36" fill="none"><rect x="1.5" y="1.5" width="33" height="33" rx="8" fill="#102739" stroke="#BE9B47" stroke-width="1.5"/><circle cx="18" cy="18" r="10.5" fill="none" stroke="#BE9B47" stroke-width="1.3" opacity=".55"/><circle cx="18" cy="18" r="6" fill="none" stroke="#BE9B47" stroke-width="1.3" opacity=".8"/><circle cx="18" cy="18" r="2.4" fill="#BE9B47"/><circle cx="28.5" cy="11" r="1.7" fill="#157A56"/><circle cx="9" cy="26" r="1.7" fill="#C2860C"/><circle cx="27" cy="27" r="1.7" fill="#BA382C"/></svg>
        <div><div class="lb-name">Compliance Risk<br>Assessment Universe</div></div>
      </div>
      <h2 class="display" style="font-size:21px;margin:22px 0 4px">Sign in</h2>
      <p style="font-size:12.5px;color:var(--muted);margin:0 0 20px">Enter your user ID and password to continue.</p>
      <div class="field"><label>User ID</label><input type="text" id="login_user" placeholder="e.g. MLRO" autocomplete="username" onkeydown="if(event.key==='Enter')$('#login_pass').focus()"></div>
      <div class="field"><label>Password</label><input type="password" id="login_pass" placeholder="\u2022\u2022\u2022\u2022\u2022\u2022" autocomplete="current-password" onkeydown="if(event.key==='Enter')doLogin()"></div>
      <div id="login_err" style="display:none;font-size:12px;color:var(--high);font-weight:600;margin:-6px 0 12px"></div>
      <button class="btn gold" style="width:100%;justify-content:center;padding:11px" onclick="doLogin()">Sign in ${arrow()}</button>
      <div style="margin-top:16px;font-size:11px;color:var(--faint);line-height:1.6;border-top:1px solid var(--line-2);padding-top:12px">
        Offline demonstration credentials \u2014 e.g. <b>MLRO</b>/ML123, <b>DMLRO</b>/DL123, <b>CMP1</b>/CMP1123, <b>BF1</b>/BF1123. The MLRO/DMLRO can create users and reset passwords under <b>Users</b>.
      </div>
    </div>
    <div class="login-foot">Strictly private &amp; confidential \u00b7 Compliance Risk Assessment Universe</div>
  </div>`;
  setTimeout(()=>{const i=$('#login_user');if(i)i.focus();startLoginBg();},30);
}
function doLogin(){
  const uid_=($('#login_user').value||'').trim().toLowerCase(),pw=$('#login_pass').value||'';
  const u=(DB.users||[]).find(x=>(x.username||'').toLowerCase()===uid_);
  const err=$('#login_err');
  if(!u||u.password!==pw){if(err){err.style.display='block';err.textContent=L('Invalid user ID or password.');}return;}
  if(u.active===false){if(err){err.style.display='block';err.textContent=L('This account is disabled. Contact your administrator.');}return;}
  DB.currentUserId=u.id;AUTHED=true;save();if(_loginBg){_loginBg.stop();_loginBg=null;}go('home');toast('Welcome, '+u.name,'ok');
}
function logout(){AUTHED=false;closeModal();VIEW={name:'home'};render();}
let _loginBg=null;
function startLoginBg(){if(window.matchMedia&&window.matchMedia('(prefers-reduced-motion: reduce)').matches)return;const c=$('#loginCanvas');if(c&&!_loginBg){_loginBg=Constellation(c,{count:40,base:'#2A4763',link:'#BE9B47',linkDist:150,linkAlpha:.18,nodeAlpha:.5,speed:.2,ragFrac:.24,palette:null});}}
function arrow(){return '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4"><path d="M5 12h14M13 6l6 6-6 6"/></svg>';}

/* ====================== HOME ====================== */
function portfolioStats(){const c={Low:0,Medium:0,High:0};DB.products.forEach(p=>c[band03(compositeScore(p))]++);return c;}
function crcaStats(){let inh={Low:0,Medium:0,High:0},res={Low:0,Medium:0,High:0},open=0,risks=0;
  DB.crcas.forEach(a=>a.risks.forEach(r=>{risks++;inh[bandCRCA(inherent(r))]++;res[bandCRCA(residual(r))]++;if(residual(r)>2)open++;}));return {inh,res,open,risks};}
function renderHome(){
  const pc=portfolioStats(),ptot=DB.products.length,cs=crcaStats();
  const finals=DB.crcas.filter(c=>c.status==='final').length;
  app().innerHTML=Lz`
  <div class="home-grid">
    <div>
      <div class="hero">
        <canvas id="heroCanvas"></canvas>
        <div class="eyebrow">Inherent Risk \u00b7 Control Assurance \u00b7 Reporting</div>
        <h1>A single universe for your compliance risk assessments.</h1>
        <p>Model inherent product risk across fully configurable risk categories and factors, then test specific exposures control-by-control. Every assessment is timestamped, visualised and diarised for retrieval.</p>
        <div class="hero-stats">
          <div class="hstat"><div class="n">${ptot}</div><div class="l">Products &amp; services</div></div>
          <div class="hstat"><div class="n">${pc.High} <span class="rag High">High</span></div><div class="l">High inherent risk</div></div>
          <div class="hstat"><div class="n">${DB.crcas.length}</div><div class="l">Control assessments \u00b7 ${finals} final</div></div>
        </div>
      </div>
      <div style="margin-top:24px" class="card card-pad">
        <div style="display:flex;justify-content:space-between;align-items:baseline;margin-bottom:14px">
          <h3 style="font-size:16px">Portfolio risk snapshot</h3><span style="font-size:11.5px;color:var(--faint)">Composite inherent rating \u00b7 ${ptot} items</span></div>
        ${ragBar(pc)}
        <div style="display:flex;justify-content:space-between;margin-top:10px;font-size:12px;color:var(--muted)">
          <span><b style="color:${RAGC.Low}">${pc.Low}</b> Low</span><span><b style="color:${RAGC.Medium}">${pc.Medium}</b> Medium</span><span><b style="color:${RAGC.High}">${pc.High}</b> High</span></div>
        <div class="divider"></div>
        <div style="display:flex;justify-content:space-between;align-items:baseline;margin-bottom:14px">
          <h3 style="font-size:16px">Control assurance snapshot</h3><span style="font-size:11.5px;color:var(--faint)">${cs.risks} risks \u00b7 ${DB.crcas.length} assessments</span></div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:18px">
          <div><div style="font-size:11px;color:var(--faint);font-weight:700;letter-spacing:.06em;margin-bottom:7px">INHERENT</div>${ragBar(cs.inh)}</div>
          <div><div style="font-size:11px;color:var(--faint);font-weight:700;letter-spacing:.06em;margin-bottom:7px">RESIDUAL</div>${ragBar(cs.res)}</div>
        </div>
        <div style="margin-top:12px;font-size:12.5px;color:var(--muted)">${cs.open>0?`<b style="color:${RAGC.High}">${cs.open}</b> residual exposure(s) remain above Low and warrant tracked remediation.`:'All assessed residual exposures are within appetite.'}</div>
      </div>
    </div>
    <div class="module-rail">
      <div class="rail-label">Open an assessment</div>
      <button class="mod-card" onclick="go('ps')"><div class="mc-bar"></div>
        <div class="mc-num">01 · INHERENT</div><h3>Product &amp; Service Risk Assessment</h3>
        <p>Score the product catalogue across configurable risk categories and weighted factors \u2014 before controls.</p>
        <div class="mc-foot"><span>${ptot} items \u00b7 ${pc.High} high</span><span class="mc-go">Open ${arrow()}</span></div></button>
      <button class="mod-card" onclick="go('crca')"><div class="mc-bar b2"></div>
        <div class="mc-num">02 · CONTROLS</div><h3>Compliance Risk &amp; Control Assessment</h3>
        <p>Test a specific product or service control-by-control \u2014 inherent to residual, with remediation tracking and a diarised report.</p>
        <div class="mc-foot"><span>${DB.crcas.length} assessments \u00b7 ${finals} final</span><span class="mc-go">Open ${arrow()}</span></div></button>
      <button class="mod-card" onclick="go('mitig')"><div class="mc-bar" style="background:var(--low)"></div>
        <div class="mc-num">03 · MITIGATION</div><h3>Risk Mitigation Register</h3>
        <p>Manage remediation work items raised from finalised assessments \u2014 routed across Business, Compliance and the MLRO / DMLRO to closure.</p>
        <div class="mc-foot"><span>${(DB.workItems||[]).length} work items \u00b7 ${(DB.workItems||[]).filter(w=>w.status!=='closed').length} open</span><span class="mc-go">Open ${arrow()}</span></div></button>
      <div class="card card-pad" style="margin-top:4px">
        <div style="font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--faint);font-weight:700;margin-bottom:10px">Methodology</div>
        <div style="font-size:12.5px;color:var(--muted);line-height:1.65">
          <b style="color:var(--ink)">Composite inherent</b> = weighted blend of risk categories (each factor-weighted to 100%), scored 0\u20133. Bands: Low \u2264 1.5, Medium \u2264 2.0, High &gt; 2.0.<br><br>
          <b style="color:var(--ink)">CRCA</b> rates each risk as (Likelihood + Impact) \u00f7 2 on a 1\u20135 scale, before and after controls. Bands: Low \u2264 2, Medium 2\u20134, High \u2265 4.</div>
      </div>
    </div>
  </div>`;
}

/* ====================== PRODUCT & SERVICE REGISTER ====================== */
let psFilter={seg:'all',q:'',model:'all'};
function psItems(){return DB.products.filter(p=>(psFilter.seg==='all'||p.segment===psFilter.seg)&&(psFilter.model==='all'||p.modelId===psFilter.model)&&(!psFilter.q||(p.name+p.category+p.segment).toLowerCase().includes(psFilter.q.toLowerCase())));}
function renderPS(){
  const segs=['all',...Array.from(new Set(DB.products.map(p=>p.segment)))];
  let items=psItems();
  app().innerHTML=Lz`
  <div class="page-head">
    <div><div class="eyebrow">Module 01 · Inherent Risk</div>
      <h1>Product &amp; Service Risk Assessment</h1>
      <p>The product catalogue scored at inherent level using ${DB.models.length} risk model${DB.models.length!==1?'s':''}. Each assessment is run against a chosen model (one or several risk lenses); scores recalculate live.</p></div>
    <div class="head-actions">
      <button class="btn" onclick="go('home')">${back()} Home</button>
      ${can('manageModel')?`<button class="btn" onclick="go('model')">${slidersIcon()} Risk models</button>`:''}
      <button class="btn" onclick="go('psReport')">${repIcon()} Generate report</button>
      ${can('editProducts')?`<button class="btn gold" onclick="editProduct()">${plus()} Add product / service</button>`:''}
    </div>
  </div>
  <div class="toolbar">
    <div class="search">${srch()}<input id="psQ" placeholder="Search products, services, categories\u2026" value="${esc(psFilter.q)}" oninput="psFilter.q=this.value;refreshPSTable()"></div>
    <select class="filter" onchange="psFilter.model=this.value;render()"><option value="all" ${psFilter.model==='all'?'selected':''}>All models</option>${DB.models.map(m=>`<option value="${m.id}" ${psFilter.model===m.id?'selected':''}>${esc(m.name)}</option>`).join('')}</select>
    <select class="filter" onchange="psFilter.seg=this.value;render()">${segs.map(s=>`<option value="${esc(s)}" ${s===psFilter.seg?'selected':''}>${s==='all'?'All segments':esc(s)}</option>`).join('')}</select>
    <span style="font-size:12.5px;color:var(--faint)">${items.length} item${items.length!==1?'s':''}</span>
  </div>
  <div id="psTable">${psTable(items)}</div>`;
}
function refreshPSTable(){$('#psTable').innerHTML=LzStr(psTable(psItems()));}
function psTable(items){
  if(!items.length)return emptyState('No products match','Adjust the filters, or add a new product or service to begin scoring.',can('editProducts')?`<button class="btn gold" onclick="editProduct()">${plus()} Add product / service</button>`:'');
  // category columns only when a single model is in view
  const singleModel = psFilter.model!=='all' ? modelById(psFilter.model) : null;
  const cats = singleModel ? singleModel.categories : [];
  const bySeg={};items.forEach(p=>{(bySeg[p.segment]=bySeg[p.segment]||[]).push(p);});
  const colspan=4+cats.length*2;
  let rows='';
  Object.keys(bySeg).forEach(seg=>{
    rows+=`<tr class="seg-row"><td colspan="${colspan}">${esc(seg)}</td></tr>`;
    bySeg[seg].forEach(p=>{
      const x=compositeScore(p);const pm=productModel(p);
      let catCells='';cats.forEach(c=>{const s=catScore(p,c);catCells+=`<td class="num tnum">${fmt(s)}</td><td class="ctr">${ragBadge(band03(s))}</td>`;});
      rows+=`<tr>
        <td><div class="cell-name">${esc(p.name)}</div><div class="cell-sub">${esc(p.category)}</div></td>
        <td><span style="font-size:11.5px;color:var(--muted)">${esc(p.type)}</span></td>
        ${singleModel?'':`<td><span class="cell-sub">${esc(pm.name)}</span></td>`}
        ${catCells}
        <td class="num tnum"><b>${fmt(x)}</b></td>
        <td><div style="display:flex;align-items:center;gap:9px;justify-content:flex-end">${ragBadge(band03(x))}
          <div class="row-actions">
            ${can('editProducts')?`<button class="mini-btn" title="Edit" onclick="editProduct('${p.id}')">${pencil()}</button>
            <button class="mini-btn del" title="Delete" onclick="delProduct('${p.id}')">${trash()}</button>`:`<button class="mini-btn" title="View" onclick="editProduct('${p.id}')">${eyeIcon()}</button>`}
          </div></div></td></tr>`;
    });
  });
  let catHeads='';cats.forEach(c=>{catHeads+=`<th class="num">${esc(c.name)}</th><th class="ctr">Rating</th>`;});
  return `<div class="tbl-wrap"><table class="grid">
    <thead><tr><th>Product / Service</th><th>Type</th>${singleModel?'':'<th>Risk model</th>'}${catHeads}<th class="num">Composite</th><th class="ctr" style="text-align:right">Rating</th></tr></thead>
    <tbody>${rows}</tbody></table></div>`;
}
function delProduct(id){const p=DB.products.find(x=>x.id===id);if(!p)return;
  confirmModal('Delete product / service',`Remove <b>${esc(p.name)}</b> from the inherent risk register? This cannot be undone.`,'Delete',()=>{DB.products=DB.products.filter(x=>x.id!==id);save();refreshPSTable();closeModal();toast('Removed from register','ok');});}

/* ---------- product editor (model-driven) ---------- */
let _edit={};
function editProduct(id){
  const p=id?DB.products.find(x=>x.id===id):null;
  _edit=p?JSON.parse(JSON.stringify(p)):{id:null,segment:'',category:'',name:'',type:'Product',modelId:DB.models[0].id,scores:{},notes:''};
  if(!_edit.modelId)_edit.modelId=DB.models[0].id;
  const ro=!can('editProducts');
  const segOptions=Array.from(new Set(DB.products.map(p=>p.segment)));
  modal(`<div class="modal wide" onclick="event.stopPropagation()">
    <div class="modal-head"><div><h3>${id?(ro?'View':'Edit'):'New'} product / service</h3><div class="mh-sub">Score every factor on its inherent merits \u2014 assume no mitigating controls.</div></div><button class="x-btn" onclick="closeModal()">\u00d7</button></div>
    <div class="modal-body">
      <div class="f-row three">
        <div class="field"><label>Segment <span class="req">*</span></label><input list="segList" id="e_seg" value="${esc(_edit.segment)}" placeholder="e.g. Retail" ${ro?'disabled':''}><datalist id="segList">${segOptions.map(s=>`<option value="${esc(s)}">`).join('')}</datalist></div>
        <div class="field"><label>Category</label><input type="text" id="e_cat" value="${esc(_edit.category)}" placeholder="e.g. Credit Cards" ${ro?'disabled':''}></div>
        <div class="field"><label>Type</label><select id="e_type" ${ro?'disabled':''}>${['Product','Service','Product / Service'].map(t=>`<option ${_edit.type===t?'selected':''}>${t}</option>`).join('')}</select></div>
      </div>
      <div class="f-row"><div class="field"><label>Product / service name <span class="req">*</span></label><input type="text" id="e_name" value="${esc(_edit.name)}" placeholder="e.g. Prepaid Cards" ${ro?'disabled':''}></div>
        <div class="field"><label>Risk model <span class="req">*</span></label><select id="e_model" onchange="changeEditModel(this.value)" ${ro?'disabled':''}>${DB.models.map(m=>`<option value="${m.id}" ${_edit.modelId===m.id?'selected':''}>${esc(m.name)} (${m.categories.length} categor${m.categories.length===1?'y':'ies'})</option>`).join('')}</select></div></div>
      <div class="live-score" id="liveScore"></div>
      <div id="modelAccs">${modelAccs(_edit)}</div>
      <div class="field"><label>Assessor notes</label><textarea id="e_notes" placeholder="Rationale, assumptions, references\u2026" ${ro?'disabled':''}>${esc(_edit.notes||'')}</textarea></div>
    </div>
    <div class="modal-foot"><span style="font-size:11.5px;color:var(--faint)">Composite = weighted blend of this model's categories</span>
      <div style="display:flex;gap:9px"><button class="btn ghost" onclick="closeModal()">${ro?'Close':'Cancel'}</button>${ro?'':`<button class="btn gold" onclick="saveProduct()">${id?'Save changes':'Add to register'}</button>`}</div></div></div>`);
  updateLive();
}
function modelAccs(p){const m=modelById(p.modelId)||DB.models[0];return (m.categories||[]).map(c=>catAccordion(c,p)).join('')||'<p style="color:var(--muted);font-size:12.5px;padding:8px 0">This model has no categories yet \u2014 add some under Risk models.</p>';}
function changeEditModel(modelId){_edit.modelId=modelId;_edit.scores=readEditScores();const el=$('#modelAccs');if(el)el.innerHTML=LzStr(modelAccs(_edit));updateLive();}
function catAccordion(cat,p,open){
  const rows=cat.factors.map(f=>{const opts=scaleOpts(f.scale);const val=getVal(p,cat.id,f.id);
    return `<div class="factor"><div class="fq"><span class="fk">${esc(f.code||'')}</span>${esc(f.q||f.label)}<span class="fw">w ${f.weight}%</span></div>
      <select data-cat="${cat.id}" data-f="${f.id}" onchange="updateLive()">${opts.map(o=>`<option value="${o[1]}" ${val===o[1]?'selected':''}>${esc(o[0])} (${o[1]})</option>`).join('')}</select></div>`;}).join('');
  return `<div class="acc ${open!==false?'open':''}"><div class="acc-head" onclick="this.parentNode.classList.toggle('open')">
    <h4>${esc(cat.name)} <span style="font-size:11px;color:var(--faint);font-weight:500">\u00b7 ${cat.weight}% of composite</span></h4>
    <div class="acc-score"><span>weighted</span><b id="acc_${cat.id}">0.00</b> ${chev()}</div></div>
    <div class="acc-body">${rows||'<p style="color:var(--muted);font-size:12.5px;padding:8px 0">No factors yet \u2014 add some in the Risk model.</p>'}</div></div>`;
}
function readEditScores(){const scores=Object.assign({},_edit.scores||{});document.querySelectorAll('select[data-cat]').forEach(s=>{const c=s.dataset.cat,f=s.dataset.f;(scores[c]=scores[c]||{})[f]=+s.value;});return scores;}
function updateLive(){
  const scores=readEditScores();const tmp={scores,modelId:_edit.modelId};const m=modelById(_edit.modelId)||DB.models[0];
  let cells='';(m.categories||[]).forEach(c=>{const s=catScore(tmp,c);const e=$('#acc_'+c.id);if(e)e.textContent=fmt(s);cells+=liveCell(c.name,s,band03(s));});
  const x=compositeScore(tmp);cells+=liveCell('Composite',x,band03(x),true);
  const ls=$('#liveScore');if(ls)ls.innerHTML=LzStr(cells);
}
function liveCell(l,v,r){return `<div class="ls"><div class="lsl">${esc(l)}</div><div class="lsv">${fmt(v)} <span class="max">/ 3.00</span> <span class="rag ${r}" style="background:${RAGBG[r]}">${r}</span></div></div>`;}
function saveProduct(){
  const seg=$('#e_seg').value.trim(),name=$('#e_name').value.trim();
  if(!seg||!name){toast('Segment and name are required','warn');return;}
  const rec={segment:seg,category:$('#e_cat').value.trim()||'\u2014',name,type:$('#e_type').value,modelId:$('#e_model').value,scores:readEditScores(),notes:$('#e_notes').value.trim(),modified:now()};
  if(_edit.id){Object.assign(DB.products.find(p=>p.id===_edit.id),rec);toast('Changes saved','ok');}
  else{DB.products.push(Object.assign({id:uid('p'),created:now()},rec));toast('Added to register','ok');}
  save();closeModal();renderPS();
}

/* ====================== RISK MODEL EDITOR ====================== */
let _modelId=null;
function curModel(){let m=modelById(_modelId);if(!m){m=DB.models[0];_modelId=m?m.id:null;}return m||{categories:[]};}
function renderModel(){
  if(!can('manageModel')){toast('Your role cannot edit the risk model','warn');return go('ps');}
  const m=curModel();const ctot=catWeightTotal(m);
  const usage=id=>DB.products.filter(p=>p.modelId===id).length;
  app().innerHTML=Lz`
  <div class="crumb no-print"><a onclick="go('ps')">Product &amp; Service Risk</a> ${chev()} <span>Risk models</span></div>
  <div class="page-head">
    <div><div class="eyebrow">Module 01 · Configuration</div><h1>Inherent Risk Models</h1>
      <p>Maintain one or more risk models. Each model is a set of risk categories and weighted factors \u2014 a model may use a single category (one risk lens) or several. Assessments select the model to apply.</p></div>
    <div class="head-actions"><button class="btn" onclick="go('ps')">${back()} Back</button><button class="btn gold" onclick="editModelMeta()">${plus()} New model</button></div>
  </div>
  <div class="card card-pad" style="margin-bottom:18px">
    <div style="font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--faint);font-weight:700;margin-bottom:10px">Risk models (${DB.models.length})</div>
    <div style="display:flex;gap:10px;flex-wrap:wrap">
      ${DB.models.map(mm=>`<button onclick="selectModel('${mm.id}')" style="text-align:left;border:1.5px solid ${mm.id===m.id?'var(--gold)':'var(--line)'};background:${mm.id===m.id?'var(--gold-l)':'#fff'};border-radius:11px;padding:11px 14px;min-width:200px;cursor:pointer">
        <div style="font-weight:700;font-size:13.5px;color:var(--ink)">${esc(mm.name)}</div>
        <div style="font-size:11.5px;color:var(--muted);margin-top:3px">${mm.categories.length} categor${mm.categories.length===1?'y':'ies'} \u00b7 ${usage(mm.id)} product(s)</div></button>`).join('')}
    </div>
  </div>
  <div class="page-head" style="margin-bottom:14px"><div><h2 style="font-size:19px">${esc(m.name)}</h2>${m.desc?`<p style="margin-top:4px">${esc(m.desc)}</p>`:''}</div>
    <div class="head-actions"><button class="btn sm" onclick="editModelMeta('${m.id}')">${pencil()} Rename</button>${DB.models.length>1?`<button class="btn sm danger" onclick="deleteModel('${m.id}')">${trash()} Delete model</button>`:''}<button class="btn sm gold" onclick="editCategory()">${plus()} Add category</button></div></div>
  <div class="card card-pad" style="margin-bottom:18px">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap">
      <div><h3 style="font-size:15px">Composite category weights</h3><div style="font-size:12px;color:var(--muted);margin-top:3px">How each category contributes to this model's composite inherent score.</div></div>
      <div style="min-width:260px;flex:1;max-width:360px">${weightMeter(ctot)}
        ${ctot!==100&&m.categories.length?`<button class="btn sm" style="margin-top:9px" onclick="normalizeCats()">${refreshIcon()} Normalise to 100%</button>`:''}</div>
    </div>
    ${m.categories.length?`<div class="divider"></div><div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:12px">
      ${m.categories.map(c=>`<div style="border:1px solid var(--line);border-radius:10px;padding:12px 14px">
        <div style="display:flex;justify-content:space-between;align-items:center"><b style="font-size:13px">${esc(c.name)}</b><span class="cell-sub">${c.factors.length} factors</span></div>
        <div style="display:flex;align-items:center;gap:8px;margin-top:8px"><input type="number" min="0" max="100" value="${c.weight}" style="width:72px;border:1px solid var(--line);border-radius:7px;padding:6px 8px" onchange="setCatWeight('${c.id}',this.value)"><span style="font-size:12px;color:var(--muted)">% of composite</span></div>
      </div>`).join('')}</div>`:''}
  </div>
  ${m.categories.map(c=>modelCatCard(c)).join('')}
  ${m.categories.length===0?emptyState('No categories in this model','Add a risk category (e.g. AML/CTF, Sanctions, Fraud) to start building this model. A model can have a single category for a one-lens assessment.',`<button class="btn gold" onclick="editCategory()">${plus()} Add category</button>`):''}`;
}
function selectModel(id){_modelId=id;renderModel();}
function editModelMeta(id){const m=id?modelById(id):null;
  modal(`<div class="modal" style="max-width:480px" onclick="event.stopPropagation()">
    <div class="modal-head"><h3>${id?'Rename':'New'} risk model</h3><button class="x-btn" onclick="closeModal()">\u00d7</button></div>
    <div class="modal-body"><div class="field"><label>Model name <span class="req">*</span></label><input type="text" id="m_name" value="${esc(m?m.name:'')}" placeholder="e.g. Sanctions Screening Model"></div>
      <div class="field"><label>Description</label><input type="text" id="m_desc" value="${esc(m?(m.desc||''):'')}" placeholder="Short description (optional)"></div>
      ${id?'':'<div class="hint">The new model starts empty \u2014 add categories and factors after creating it.</div>'}</div>
    <div class="modal-foot"><span></span><div style="display:flex;gap:9px"><button class="btn ghost" onclick="closeModal()">Cancel</button><button class="btn gold" onclick="saveModelMeta('${id||''}')">${id?'Save':'Create'}</button></div></div></div>`);}
function saveModelMeta(id){const name=$('#m_name').value.trim();if(!name){toast('Name is required','warn');return;}const desc=$('#m_desc').value.trim();
  if(id){const m=modelById(id);m.name=name;m.desc=desc;}
  else{const nm={id:uid('m'),name,desc,categories:[]};DB.models.push(nm);_modelId=nm.id;}
  save();closeModal();renderModel();toast(id?'Model updated':'Model created','ok');}
function deleteModel(id){if(DB.models.length<=1){toast('At least one model is required','warn');return;}
  const used=DB.products.filter(p=>p.modelId===id);const m=modelById(id);
  if(used.length){toast(used.length+' product(s) use this model \u2014 reassign them first','warn');return;}
  confirmModal('Delete model',`Delete the risk model <b>${esc(m.name)}</b> and its ${m.categories.length} categor${m.categories.length===1?'y':'ies'}?`,'Delete',()=>{DB.models=DB.models.filter(x=>x.id!==id);_modelId=DB.models[0].id;save();closeModal();renderModel();toast('Model deleted','ok');});}
function weightMeter(total){const cls=total===100?'ok':total>100?'bad':'warn';const barcls=total===100?'':total>100?'over':'under';
  return `<div class="wmeter"><div class="bar ${barcls}"><i style="width:${Math.min(100,total)}%"></i></div><b class="${cls}">${total}%</b></div>`;}
function modelCatCard(c){
  const ftot=factorWeightTotal(c);
  const rows=c.factors.map(f=>`<div class="mrow">
    <input value="${esc(f.code||'')}" placeholder="A" onchange="setFactor('${c.id}','${f.id}','code',this.value)">
    <input value="${esc(f.label||'')}" placeholder="Factor name" onchange="setFactor('${c.id}','${f.id}','label',this.value)">
    <select onchange="setFactor('${c.id}','${f.id}','scale',this.value)">${Object.keys(SCALES).map(k=>`<option value="${k}" ${f.scale===k?'selected':''}>${esc(SCALES[k].name)}</option>`).join('')}</select>
    <div style="display:flex;align-items:center;gap:6px"><input type="number" min="0" max="100" value="${f.weight}" style="width:64px" onchange="setFactor('${c.id}','${f.id}','weight',this.value)">
      <button class="mini-btn del" title="Delete factor" onclick="delFactor('${c.id}','${f.id}')">${trash()}</button></div>
  </div>`).join('');
  return `<div class="card card-pad" style="margin-bottom:16px">
    <div style="display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap;margin-bottom:6px">
      <div><h3 style="font-size:16px">${esc(c.name)}</h3><div style="font-size:12px;color:var(--muted);margin-top:2px">${c.factors.length} underlying factors \u00b7 ${c.weight}% of composite</div></div>
      <div style="display:flex;gap:8px;align-items:center">
        <div style="min-width:170px">${weightMeter(ftot)}</div>
        ${ftot!==100&&c.factors.length?`<button class="btn sm" onclick="normalizeFactors('${c.id}')">${refreshIcon()} Normalise</button>`:''}
        <button class="btn sm" onclick="editCategory('${c.id}')">${pencil()} Rename</button>
        <button class="btn sm danger" onclick="delCategory('${c.id}')">${trash()} Delete</button>
      </div>
    </div>
    <div class="divider"></div>
    <div style="display:grid;grid-template-columns:60px 1fr 92px 96px;gap:10px;font-size:10.5px;letter-spacing:.06em;text-transform:uppercase;color:var(--faint);font-weight:700;padding-bottom:2px">
      <div>Code</div><div>Factor</div><div>Scale</div><div>Weight</div></div>
    ${rows||'<p style="color:var(--muted);font-size:12.5px;padding:6px 0">No factors yet.</p>'}
    <button class="btn sm" style="margin-top:12px" onclick="addFactor('${c.id}')">${plus()} Add factor</button>
  </div>`;
}
function setCatWeight(id,v){curModel().categories.find(c=>c.id===id).weight=Math.max(0,+v||0);save();renderModel();}
function setFactor(cid,fid,k,v){const f=curModel().categories.find(c=>c.id===cid).factors.find(x=>x.id===fid);f[k]=(k==='weight')?Math.max(0,+v||0):v;save();if(k==='weight')renderModel();}
function addFactor(cid){const c=curModel().categories.find(c=>c.id===cid);c.factors.push({id:uid('f'),code:'',label:'New factor',weight:0,scale:'sev',q:''});save();renderModel();}
function delFactor(cid,fid){const c=curModel().categories.find(c=>c.id===cid);const f=c.factors.find(x=>x.id===fid);confirmModal('Delete factor',`Remove <b>${esc(f.label||f.code)}</b> from ${esc(c.name)}? Existing product scores for this factor will be dropped.`,'Delete',()=>{c.factors=c.factors.filter(x=>x.id!==fid);DB.products.forEach(p=>{if(p.scores[cid])delete p.scores[cid][fid];});save();closeModal();renderModel();toast('Factor removed','ok');});}
function normalizeFactors(cid){const c=curModel().categories.find(c=>c.id===cid);const t=factorWeightTotal(c);if(!t)return;c.factors.forEach(f=>f.weight=Math.round(f.weight/t*100));fixRounding(c.factors);save();renderModel();toast('Weights normalised to 100%','ok');}
function normalizeCats(){const m=curModel();const t=catWeightTotal(m);if(!t)return;m.categories.forEach(c=>c.weight=Math.round(c.weight/t*100));fixRounding(m.categories);save();renderModel();toast('Category weights normalised','ok');}
function fixRounding(arr){const s=arr.reduce((a,x)=>a+x.weight,0);if(s!==100&&arr.length){arr[0].weight+=100-s;}}
function editCategory(id){const c=id?curModel().categories.find(x=>x.id===id):null;
  modal(`<div class="modal" style="max-width:480px" onclick="event.stopPropagation()">
    <div class="modal-head"><h3>${id?'Rename':'New'} risk category</h3><button class="x-btn" onclick="closeModal()">\u00d7</button></div>
    <div class="modal-body">
      <div class="field"><label>Category name <span class="req">*</span></label><input type="text" id="cat_name" value="${esc(c?c.name:'')}" placeholder="e.g. Sanctions"></div>
      ${id?'':`<div class="field"><label>Weight in composite (%)</label><input type="number" id="cat_w" min="0" max="100" value="${curModel().categories.length?0:100}"><div class="hint">You can adjust this and add factors after creating the category.</div></div>`}
    </div>
    <div class="modal-foot"><span></span><div style="display:flex;gap:9px"><button class="btn ghost" onclick="closeModal()">Cancel</button><button class="btn gold" onclick="saveCategory('${id||''}')">${id?'Save':'Create'}</button></div></div></div>`);
}
function saveCategory(id){const name=$('#cat_name').value.trim();if(!name){toast('Name is required','warn');return;}const m=curModel();
  if(id){m.categories.find(c=>c.id===id).name=name;}
  else{m.categories.push({id:uid('cat'),name,weight:Math.max(0,+$('#cat_w').value||0),factors:[]});}
  save();closeModal();renderModel();toast(id?'Renamed':'Category added','ok');}
function delCategory(id){const m=curModel();const c=m.categories.find(x=>x.id===id);confirmModal('Delete category',`Remove the entire <b>${esc(c.name)}</b> category and its ${c.factors.length} factor(s)? Product scores under it will be dropped.`,'Delete',()=>{m.categories=m.categories.filter(x=>x.id!==id);DB.products.forEach(p=>{if(p.scores)delete p.scores[id];});save();closeModal();renderModel();toast('Category removed','ok');});}

/* ====================== PRODUCT & SERVICE REPORT ====================== */
function renderPSReport(){
  const ps=DB.products.slice();
  const c={Low:0,Medium:0,High:0};ps.forEach(p=>c[band03(compositeScore(p))]++);
  const ranked=ps.map(p=>({p,value:compositeScore(p),rating:band03(compositeScore(p))})).sort((a,b)=>b.value-a.value);
  const top=ranked.slice(0,8).map(r=>({label:r.p.name,value:r.value,rating:r.rating}));
  const segMap={};ps.forEach(p=>{const s=segMap[p.segment]=segMap[p.segment]||{n:0,sum:0,High:0};s.n++;s.sum+=compositeScore(p);if(band03(compositeScore(p))==='High')s.High++;});
  const highItems=ranked.filter(r=>r.rating==='High');
  const modelGroups=DB.models.map(m=>{const list=ps.filter(p=>p.modelId===m.id);const cc={Low:0,Medium:0,High:0};list.forEach(p=>cc[band03(compositeScore(p))]++);const avg=list.length?list.reduce((a,p)=>a+compositeScore(p),0)/list.length:0;return {m,n:list.length,cc,avg};}).filter(g=>g.n>0);
  const total=ps.length||1;const avgAll=ps.reduce((a,p)=>a+compositeScore(p),0)/total;
  const pct=n=>Math.round(n/total*100);
  const segByAvg=Object.keys(segMap).map(s=>({s,avg:segMap[s].sum/segMap[s].n,n:segMap[s].n,High:segMap[s].High})).sort((a,b)=>b.avg-a.avg);
  const topSeg=segByAvg[0];const appetite=DB.meta.riskAppetite||'Medium';
  const ts=now();
  // ---- detailed executive summary ----
  const exec=`
    <p style="margin:0 0 12px">This report presents the inherent financial-crime risk assessment of the ${esc(DB.meta.institution||'institution')} product and service catalogue as at ${fmtDate(ts)}. The assessment spans <b>${total}</b> product${total!==1?'s':''} and service${total!==1?'s':''} across <b>${Object.keys(segMap).length}</b> business segment${Object.keys(segMap).length!==1?'s':''}, evaluated against <b>${modelGroups.length}</b> risk model${modelGroups.length!==1?'s':''}. Inherent risk is assessed <b>before</b> the effect of mitigating controls, isolating the intrinsic exposure each offering presents so that control-assurance and supervisory effort can be directed where it matters most.</p>
    <p style="margin:0 0 12px">On a composite basis the portfolio carries a weighted-average inherent score of <b>${fmt(avgAll)} / 3.00</b>, placing it in the <b>${band03(avgAll)}</b> band overall. The distribution is <b style="color:${RAGC.High}">${c.High} High</b> (${pct(c.High)}%), <b style="color:${RAGC.Medium}">${c.Medium} Medium</b> (${pct(c.Medium)}%) and <b style="color:${RAGC.Low}">${c.Low} Low</b> (${pct(c.Low)}%). ${c.High?`The presence of ${c.High} higher-risk offering${c.High!==1?'s':''} indicates a meaningful tail of inherent exposure that warrants prioritised, evidenced control assurance.`:`No offering currently breaches the High threshold on a composite basis, indicating a generally contained inherent-risk profile relative to a stated ${esc(appetite)} appetite.`}</p>
    <p style="margin:0 0 12px">Risk is not evenly distributed across the book. ${topSeg?`The <b>${esc(topSeg.s)}</b> segment shows the highest average inherent exposure (<b>${fmt(topSeg.avg)}</b>, ${topSeg.High} high-rated item${topSeg.High!==1?'s':''}), and should anchor the next cycle of control testing.`:''} ${highItems.length?`The most material individual exposures are <b>${highItems.slice(0,3).map(r=>esc(r.p.name)+' ('+fmt(r.value)+')').join('</b>, <b>')}</b>${highItems.length>3?`, together with ${highItems.length-3} further high-rated item${highItems.length-3!==1?'s':''}`:''}. These are driven primarily by features such as cross-border reach, cash intensity, speed of value movement and anonymity potential inherent to the products concerned.`:`The leading exposures by composite score are <b>${ranked.slice(0,3).map(r=>esc(r.p.name)+' ('+fmt(r.value)+')').join('</b>, <b>')}</b>.`}</p>
    <p style="margin:0">Recommended actions: (1) prioritise the High-rated offering${c.High!==1?'s':''} for a documented Compliance Risk &amp; Control Assessment to establish residual risk and remediation; (2) confirm that controls over the ${topSeg?esc(topSeg.s)+' ':''}segment and any cross-border or cash-intensive products are commensurate with the inherent ratings; (3) re-perform this inherent assessment at least annually, and on any material product change or methodology update, retaining each iteration for audit. This assessment should be read together with the institution's enterprise-wide risk assessment and the relevant control-assessment reports.</p>`;
  const nm3=(arr)=>arr.slice(0,3).map(r=>esc(r.p.name)+' ('+fmt(r.value)+')').join('، ');
  const execAr=`
    <p style="margin:0 0 12px" dir="rtl">يعرض هذا التقرير تقييم مخاطر الجرائم المالية الكامنة لمحفظة منتجات وخدمات ${esc(DB.meta.institution||'المؤسسة')} كما في ${fmtDate(ts)}. يغطّي التقييم <b>${total}</b> منتجاً وخدمة عبر <b>${Object.keys(segMap).length}</b> قطاعاً، ومُقيّمة وفق <b>${modelGroups.length}</b> نموذجاً للمخاطر. تُقيَّم المخاطر الكامنة <b>قبل</b> أثر الضوابط المخفِّفة، لعزل التعرّض الجوهري لكل عرض وتوجيه جهود ضمان الضوابط والرقابة حيث تشتدّ الحاجة إليها.</p>
    <p style="margin:0 0 12px" dir="rtl">على أساس مركّب، تحمل المحفظة متوسط درجة مخاطر كامنة موزوناً قدره <b>${fmt(avgAll)} / 3.00</b>، ضمن فئة <b>${L(band03(avgAll))}</b> إجمالاً. ويتوزّع التصنيف إلى <b style="color:${RAGC.High}">${c.High} مرتفع</b> (${pct(c.High)}٪)، و<b style="color:${RAGC.Medium}">${c.Medium} متوسط</b> (${pct(c.Medium)}٪)، و<b style="color:${RAGC.Low}">${c.Low} منخفض</b> (${pct(c.Low)}٪). ${c.High?`ويشير وجود ${c.High} عرضاً مرتفع المخاطر إلى ذيلٍ ملموس من التعرّض الكامن يستدعي ضماناً موثّقاً ومُسنداً للضوابط.`:`ولا يتجاوز أي عرض حدّ "المرتفع" على أساس مركّب، ما يدلّ على ملف مخاطر كامنة محتوى نسبياً مقارنةً بسقف تقبّل المخاطر المعتمد.`}</p>
    <p style="margin:0 0 12px" dir="rtl">لا تتوزّع المخاطر بالتساوي عبر المحفظة. ${topSeg?`إذ يُظهر قطاع <b>${esc(topSeg.s)}</b> أعلى متوسط تعرّض كامن (<b>${fmt(topSeg.avg)}</b>، ${topSeg.High} بنداً مرتفعاً)، وينبغي أن يكون محور دورة اختبار الضوابط القادمة.`:''} ${highItems.length?`وأبرز التعرّضات الفردية هي <b>${nm3(highItems)}</b>${highItems.length>3?`، إضافةً إلى ${highItems.length-3} بنداً مرتفعاً آخر`:''}، وتُعزى أساساً إلى خصائص مثل الامتداد عبر الحدود وكثافة النقد وسرعة انتقال القيمة وإمكانية إخفاء الهوية المتأصّلة في هذه المنتجات.`:`وأبرز التعرّضات بحسب الدرجة المركّبة هي <b>${nm3(ranked)}</b>.`}</p>
    <p style="margin:0" dir="rtl">الإجراءات الموصى بها: (1) إعطاء الأولوية للعروض المصنّفة "مرتفعة" لإجراء تقييم موثّق لمخاطر الالتزام والضوابط لتحديد المخاطر المتبقية والمعالجة؛ (2) التأكد من أن الضوابط على ${topSeg?esc(topSeg.s)+' و':''}أي منتجات عابرة للحدود أو كثيفة النقد تتناسب مع التصنيفات الكامنة؛ (3) إعادة تنفيذ هذا التقييم سنوياً على الأقل، وعند أي تغيير جوهري في المنتجات أو تحديث للمنهجية، مع الاحتفاظ بكل نسخة لأغراض التدقيق. ويُقرأ هذا التقييم جنباً إلى جنب مع التقييم المؤسسي للمخاطر وتقارير تقييم الضوابط ذات الصلة.</p>`;
  app().innerHTML=Lz`
  <div class="crumb no-print"><a onclick="go('ps')">Product &amp; Service Risk</a> ${chev()} <span>Report</span></div>
  <div class="page-head no-print"><div><div class="eyebrow">Board &amp; Committee Reporting</div><h1>Inherent Risk Assessment Report</h1></div>
    <div class="head-actions"><button class="btn" onclick="go('ps')">${back()} Back</button>${can('export')?`<button class="btn gold" onclick="exportExcelPS()">${xlsIcon()} Export Excel</button><button class="btn" onclick="exportPSCsv()">${csvIcon()} CSV</button>`:''}<button class="btn primary" onclick="window.print()">${printIcon()} Print / Save PDF</button></div></div>
  <div class="report">
    <div class="rep-band"><div class="rb-eyebrow">${esc(DB.meta.institution)} \u00b7 Inherent Risk Assessment</div>
      <h2>Products &amp; Services \u2014 Inherent Risk</h2>
      <div class="rb-meta"><div>Prepared by<b>${esc(DB.meta.assessor||DB.meta.unit||'\u2014')}</b></div><div>Period<b>FY ${esc(DB.meta.period||'')}</b></div><div>Items<b>${ps.length}</b></div><div>Risk appetite<b>${esc(appetite)}</b></div><div>Generated<b>${fmtDateTime(ts)}</b></div></div></div>
    <div class="rep-section"><h3>Executive summary</h3><div class="rs-sub">Prepared for the Risk &amp; Compliance Committee</div>
      <div class="exec-narr">${isAr()?execAr:exec}</div></div>
    <div class="rep-section"><h3>Risk distribution</h3><div class="rs-sub">Composite rating and risk-model breakdown</div>
      <div class="chart-grid">
        <div class="chart-box"><h4>Composite rating</h4><div class="cb-sub">All ${ps.length} items</div>
          <div style="display:flex;gap:18px;align-items:center;flex-wrap:wrap">${donut([{value:c.Low,color:RAGC.Low},{value:c.Medium,color:RAGC.Medium},{value:c.High,color:RAGC.High}],{center:ps.length,centerLabel:'ITEMS'})}
            <div style="flex:1;min-width:120px">${ragRow('Low',c.Low,ps.length)}${ragRow('Medium',c.Medium,ps.length)}${ragRow('High',c.High,ps.length)}</div></div></div>
        <div class="chart-box"><h4>By risk model</h4><div class="cb-sub">Rating mix and average per model</div>
          ${modelGroups.map(g=>`<div style="margin-bottom:12px"><div style="display:flex;justify-content:space-between;font-size:11px;color:var(--faint);font-weight:700;margin-bottom:6px"><span>${esc(g.m.name.toUpperCase())}</span><span>avg ${fmt(g.avg)} \u00b7 ${g.n} item(s)</span></div>${ragBar(g.cc)}</div>`).join('')}
          ${ragLegend()}</div>
      </div></div>
    <div class="rep-section"><h3>Inherent risk ranking</h3><div class="rs-sub">Top exposures by composite score (0\u20133 scale)</div><div class="chart-box">${hbars(top,{max:3})}</div></div>
    <div class="rep-section"><h3>Segment heat profile</h3><div class="rs-sub">Average composite score and high-risk count per segment</div>
      <div class="tbl-wrap"><table class="grid"><thead><tr><th>Segment</th><th class="num">Items</th><th class="num">Avg composite</th><th class="ctr">Avg rating</th><th class="num">High-risk</th><th>Concentration</th></tr></thead>
        <tbody>${segByAvg.map(o=>`<tr><td class="cell-name">${esc(o.s)}</td><td class="num tnum">${o.n}</td><td class="num tnum">${fmt(o.avg)}</td><td class="ctr">${ragBadge(band03(o.avg))}</td><td class="num tnum">${o.High}</td><td><div style="width:140px;height:8px;border-radius:4px;background:var(--line-2);overflow:hidden"><div style="height:100%;width:${(o.avg/3*100).toFixed(0)}%;background:${RAGC[band03(o.avg)]}"></div></div></td></tr>`).join('')}</tbody></table></div></div>
    <div class="rep-section"><h3>Full inherent risk register</h3><div class="rs-sub">Complete catalogue with risk model and composite score</div>
      <div class="tbl-wrap"><table class="grid"><thead><tr><th>Product / Service</th><th>Segment</th><th>Type</th><th>Risk model</th><th class="num">Composite</th><th class="ctr">Rating</th></tr></thead>
        <tbody>${ranked.map(r=>{const p=r.p;return `<tr><td class="cell-name">${esc(p.name)}</td><td>${esc(p.segment)}</td><td style="color:var(--muted);font-size:12px">${esc(p.type)}</td><td style="font-size:12px">${esc(productModel(p).name)}</td><td class="num tnum"><b>${fmt(r.value)}</b></td><td class="ctr">${ragBadge(r.rating)}</td></tr>`;}).join('')}</tbody></table></div></div>
    <div class="rep-section" style="color:var(--faint);font-size:11px;line-height:1.6">Methodology \u2014 within each model, every risk category is factor-weighted to 100% and scored 0\u20133; the composite is the category-weighted blend defined by that model. Bands: Low \u2264 1.5; Medium \u2264 2.0; High &gt; 2.0. Inherent risk is assessed before mitigating controls; residual exposure is assessed in the CRCA module.<br>Reference CRAU/PSRA/${esc(DB.meta.period||'')} \u00b7 Generated ${fmtDateTime(ts)} \u00b7 Strictly private &amp; confidential \u00b7 Compliance Risk Assessment Universe.</div>
  </div>`;
}
function exportPSCsv(){
  const h=['Segment','Category','Product/Service','Type','Risk Model'];
  DB.models.forEach(m=>m.categories.forEach(c=>c.factors.forEach(f=>h.push(m.name+' :: '+c.name+' :: '+(f.code?f.code+' ':'')+f.label))));
  h.push('Composite Score','Composite Rating');
  const lines=[h.join(',')];
  DB.products.forEach(p=>{const row=[p.segment,p.category,p.name,p.type,productModel(p).name];
    DB.models.forEach(m=>m.categories.forEach(c=>c.factors.forEach(f=>row.push(p.modelId===m.id?getVal(p,c.id,f.id):''))));
    const x=compositeScore(p);row.push(fmt(x),band03(x));
    lines.push(row.map(csvCell).join(','));});
  download('Inherent_Risk_'+(DB.meta.period||'')+'_'+stamp()+'.csv',lines.join('\n'),'text/csv');toast('CSV exported','ok');
}

/* ====================== CRCA REGISTER ====================== */
function renderCRCAList(){
  app().innerHTML=Lz`
  <div class="page-head"><div><div class="eyebrow">Module 02 · Control Assurance</div><h1>Compliance Risk &amp; Control Assessment</h1>
    <p>A diarised register of control assessments. Each entry tests a specific product or service control-by-control and is retained with version history for retrieval and amendment.</p></div>
    <div class="head-actions"><button class="btn" onclick="go('home')">${back()} Home</button>${can('createCRCA')?`<button class="btn gold" onclick="newCRCA()">${plus()} New assessment</button>`:''}</div></div>
  <div id="crcaList">${crcaListBody()}</div>`;
}
function crcaListBody(){
  if(!DB.crcas.length)return emptyState('No assessments yet','Create your first Compliance Risk &amp; Control Assessment to begin testing a product or service control-by-control.',`<button class="btn gold" onclick="newCRCA()">${plus()} New assessment</button>`);
  const rows=DB.crcas.slice().sort((a,b)=>(b.modified||'').localeCompare(a.modified||'')).map(c=>{
    const res={Low:0,Medium:0,High:0};c.risks.forEach(r=>res[bandCRCA(residual(r))]++);
    const open=c.risks.filter(r=>residual(r)>2).length;
    return `<tr onclick="go('crcaDetail','${c.id}')" style="cursor:pointer">
      <td><div class="cell-name">${esc(c.name)}</div><div class="cell-sub">${esc(c.scope||'')}</div></td>
      <td><span class="status-chip ${c.status}">${c.status==='final'?'Finalised':'Draft'}</span></td>
      <td class="ctr"><span class="ref-chip">v${c.version||1}</span></td>
      <td class="num tnum">${c.risks.length}</td>
      <td style="min-width:120px">${ragBar(res)}</td>
      <td class="num tnum">${open>0?`<b style="color:${RAGC.High}">${open}</b>`:'0'}</td>
      <td><div class="cell-sub">${fmtDate(c.modified)}</div></td>
      <td><div class="row-actions" onclick="event.stopPropagation()"><button class="mini-btn" title="Duplicate" onclick="dupCRCA('${c.id}')">${copyIcon()}</button><button class="mini-btn del" title="Delete" onclick="delCRCA('${c.id}')">${trash()}</button></div></td></tr>`;
  }).join('');
  return `<div class="tbl-wrap"><table class="grid"><thead><tr><th>Assessment</th><th>Status</th><th class="ctr">Version</th><th class="num">Risks</th><th>Residual profile</th><th class="num">Open</th><th>Last updated</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
}
let _ce={};
function newCRCA(){_ce={id:null,name:'',scope:'',assessor:DB.meta.assessor||DB.meta.unit||'',objective:''};crcaHeaderModal('Create assessment','Create &amp; open');}
function crcaHeaderModal(title,cta){
  modal(`<div class="modal" onclick="event.stopPropagation()"><div class="modal-head"><div><h3>${title}</h3><div class="mh-sub">Define the product or service under assessment.</div></div><button class="x-btn" onclick="closeModal()">\u00d7</button></div>
    <div class="modal-body">
      <div class="field"><label>Product / service under assessment <span class="req">*</span></label><input type="text" id="c_name" value="${esc(_ce.name)}" placeholder="e.g. Cash Deposits"></div>
      <div class="f-row"><div class="field"><label>Scope / segment</label><input type="text" id="c_scope" value="${esc(_ce.scope)}" placeholder="e.g. Retail / Individual"></div>
        <div class="field"><label>Assessor</label><input type="text" id="c_assessor" value="${esc(_ce.assessor)}" placeholder="e.g. Compliance Unit"></div></div>
      <div class="field"><label>Assessment objective</label><textarea id="c_obj" placeholder="Purpose and boundaries of this assessment\u2026">${esc(_ce.objective||'')}</textarea></div>
    </div>
    <div class="modal-foot"><span></span><div style="display:flex;gap:9px"><button class="btn ghost" onclick="closeModal()">Cancel</button><button class="btn gold" onclick="saveCRCAHeader()">${cta}</button></div></div></div>`);
}
function saveCRCAHeader(){
  const name=$('#c_name').value.trim();if(!name){toast('Name is required','warn');return;}
  const data={name,scope:$('#c_scope').value.trim(),assessor:$('#c_assessor').value.trim(),objective:$('#c_obj').value.trim(),modified:now()};
  if(_ce.id){const c=DB.crcas.find(x=>x.id===_ce.id);Object.assign(c,data);if(c.status==='final'){c.version=(c.version||1)+1;c.status='draft';c.history.push({version:c.version,at:now(),by:data.assessor||'\u2014',action:'Header amended; assessment re-opened.'});}save();closeModal();renderCRCADetail(c.id);toast('Updated','ok');}
  else{const c=Object.assign({id:uid('c'),status:'draft',version:1,created:now(),risks:[],history:[{version:1,at:now(),by:data.assessor||'\u2014',action:'Assessment created.'}]},data);DB.crcas.push(c);save();closeModal();go('crcaDetail',c.id);toast('Assessment created','ok');}
}
function dupCRCA(id){const c=DB.crcas.find(x=>x.id===id);if(!c)return;const copy=JSON.parse(JSON.stringify(c));copy.id=uid('c');copy.name=c.name+' (copy)';copy.status='draft';copy.version=1;copy.created=now();copy.modified=now();copy.finalizedAt=null;copy.risks.forEach(r=>r.id=uid('r'));copy.history=[{version:1,at:now(),by:c.assessor||'\u2014',action:'Duplicated from '+c.name+'.'}];DB.crcas.push(copy);save();$('#crcaList').innerHTML=LzStr(crcaListBody());toast('Duplicated','ok');}
function delCRCA(id){const c=DB.crcas.find(x=>x.id===id);if(!c)return;confirmModal('Delete assessment',`Permanently delete <b>${esc(c.name)}</b> and its ${c.risks.length} risk line(s)?`,'Delete',()=>{DB.crcas=DB.crcas.filter(x=>x.id!==id);save();closeModal();$('#crcaList').innerHTML=LzStr(crcaListBody());toast('Deleted','ok');});}

/* ====================== CRCA DETAIL ====================== */
function renderCRCADetail(id){
  const c=DB.crcas.find(x=>x.id===id);if(!c)return go('crca');
  const inh={Low:0,Medium:0,High:0},res={Low:0,Medium:0,High:0};c.risks.forEach(r=>{inh[bandCRCA(inherent(r))]++;res[bandCRCA(residual(r))]++;});
  const st=c.status||'draft';
  const editable = st==='draft' && can('editRisks');
  const stLabel = st==='final'?'Finalised':st==='submitted'?'Submitted for approval':'Draft';
  const wiCount=(DB.workItems||[]).filter(w=>w.crcaId===c.id).length;
  let actions=`<button class="btn" onclick="go('crca')">${back()} Register</button>`;
  if(editable) actions+=`<button class="btn" onclick="crcaEditHeader('${c.id}')">${pencil()} Details</button>`;
  actions+=`<button class="btn" onclick="crcaHistory('${c.id}')">${histIcon()} History</button><button class="btn" onclick="go('crcaReport','${c.id}')">${repIcon()} Report</button>`;
  if(st==='draft' && isRole('Compliance')) actions+=`<button class="btn gold" onclick="submitCRCA('${c.id}')">${arrow()} Submit for approval</button>`;
  if(st==='draft' && can('approve')) actions+=`<button class="btn gold" onclick="approveCRCA('${c.id}')">${checkIcon()} Finalise &amp; diarise</button>`;
  if(st==='submitted' && can('approve')) actions+=`<button class="btn" onclick="returnCRCA('${c.id}')">${back()} Return</button><button class="btn gold" onclick="approveCRCA('${c.id}')">${checkIcon()} Approve &amp; finalise</button>`;
  if(st==='final' && can('approve')) actions+=`<button class="btn" onclick="reopenCRCA('${c.id}')">${unlockIcon()} Re-open</button>`;
  const banner = st==='submitted'
    ? `<div class="card card-pad" style="margin-bottom:16px;border-left:3px solid var(--med);display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap"><div style="font-size:13px;color:var(--text)">${lockIcon()} Submitted by <b>${esc(userName(c.submittedBy))}</b> on ${fmtDate(c.submittedAt)} \u2014 awaiting MLRO / DMLRO approval before final ratings are assigned.</div>${can('approve')?'':'<span style="font-size:12px;color:var(--faint)">Read-only for your role</span>'}</div>`
    : st==='final'
    ? `<div class="card card-pad" style="margin-bottom:16px;border-left:3px solid var(--low);display:flex;justify-content:space-between;align-items:center;gap:14px;flex-wrap:wrap"><div style="font-size:13px;color:var(--text)">${checkIcon()} Approved &amp; finalised by <b>${esc(c.approvedByName||userName(c.approvedBy))}</b> (MLRO/DMLRO) on ${fmtDate(c.finalizedAt)}. Final ratings are locked.</div><button class="btn sm gold" onclick="go('mitig')">${arrow()} Mitigation register${wiCount?` \u00b7 ${wiCount}`:''}</button></div>`
    : '';
  app().innerHTML=Lz`
  <div class="crumb no-print"><a onclick="go('crca')">CRCA Register</a> ${chev()} <span>${esc(c.name)}</span></div>
  <div class="page-head"><div>
    <div class="eyebrow">${esc(c.scope||'Control Assessment')} \u00b7 <span class="status-chip ${st}">${stLabel}</span> \u00b7 v${c.version||1}</div>
    <h1>${esc(c.name)}</h1>
    <div class="kv"><div>Assessor<b>${esc(c.assessor||'\u2014')}</b></div><div>Created<b>${fmtDate(c.created)}</b></div><div>Last updated<b>${fmtDateTime(c.modified)}</b></div>${c.finalizedAt?`<div>Approved by<b>${esc(c.approvedByName||userName(c.approvedBy))}</b></div>`:''}</div></div>
    <div class="head-actions">${actions}</div></div>
  ${banner}
  <div class="stat-strip">
    <div class="stat"><div class="sl">Risks assessed</div><div class="sv">${c.risks.length}</div><div class="sb">${miniSeg(res)}</div></div>
    <div class="stat"><div class="sl">Inherent · High</div><div class="sv" style="color:${RAGC.High}">${inh.High}<span class="unit"> / ${c.risks.length}</span></div><div class="sb">${miniSeg(inh)}</div></div>
    <div class="stat"><div class="sl">Residual · High</div><div class="sv" style="color:${res.High?RAGC.High:RAGC.Low}">${res.High}<span class="unit"> / ${c.risks.length}</span></div><div class="sb">${miniSeg(res)}</div></div>
    <div class="stat"><div class="sl">Control uplift</div><div class="sv" style="color:${RAGC.Low}">${inh.High-res.High>=0?'\u2212':'+'}${Math.abs(inh.High-res.High)}<span class="unit"> high cleared</span></div></div>
  </div>
  <div class="toolbar"><h3 style="font-size:16px;margin-right:auto">Risk &amp; control register</h3>
    ${editable?`<button class="btn gold" onclick="editRisk('${c.id}')">${plus()} Add risk</button>`:`<span style="font-size:12px;color:var(--faint)">${lockIcon()} ${st==='final'?'Finalised \u2014 re-open to amend':st==='submitted'?'Locked during approval':'Read-only for your role'}</span>`}</div>
  <div id="riskTable">${riskTable(c)}</div>`;
}
function riskTable(c){
  const st=c.status||'draft', editable=st==='draft'&&can('editRisks'), isFinal=st==='final';
  if(!c.risks.length)return emptyState('No risks captured','Add the first risk to begin assessing controls for this product or service.',editable?`<button class="btn gold" onclick="editRisk('${c.id}')">${plus()} Add risk</button>`:'');
  const rows=c.risks.map(r=>{const ih=inherent(r),rs=residual(r),fin=+r.finalResidual||rs;
    const wis=(DB.workItems||[]).filter(w=>w.riskId===r.id);
    const ev=(r.evidence||[]).length;
    let act=`<button class="mini-btn" title="${editable?'Edit':'View'}" onclick="editRisk('${c.id}','${r.id}')">${editable?pencil():eyeIcon()}</button>`;
    if(isFinal&&can('createWorkItems')) act+=`<button class="mini-btn" title="Create work item" onclick="newWorkItem('${c.id}','${r.id}')">${flagIcon()}</button>`;
    if(editable) act+=`<button class="mini-btn del" title="Delete" onclick="delRisk('${c.id}','${r.id}')">${trash()}</button>`;
    return `<tr><td><span class="ref-chip">${esc(r.ref)}</span>${ev?`<span title="${ev} evidence" style="margin-left:5px;color:var(--faint)">${clipIconMini()}</span>`:''}</td>
      <td><span class="type-chip">${esc(r.riskType||'\u2014')}</span></td>
      <td style="max-width:300px"><div class="cell-name" style="font-weight:500;white-space:normal">${esc(clip(r.description,130))}</div>${wis.length?`<div style="margin-top:4px;display:flex;gap:5px;flex-wrap:wrap">${wis.map(w=>`<span class="ref-chip" style="cursor:pointer;font-size:10px" onclick="go('mitigDetail','${w.id}')">${esc(w.ref)} \u00b7 ${WI_STATUS[w.status].label}</span>`).join('')}</div>`:''}</td>
      <td class="ctr tnum">${fmt(ih)}</td><td class="ctr">${ragBadge(bandCRCA(ih))}</td>
      <td class="ctr tnum">${r.controlRating||'\u2014'}</td>
      <td class="ctr tnum">${fmt(rs)}</td><td class="ctr">${ragBadge(bandCRCA(rs))}</td>
      <td class="ctr">${ragBadge(bandCRCA(fin))}</td>
      <td><div class="row-actions">${act}</div></td></tr>`;}).join('');
  return `<div class="tbl-wrap"><table class="grid"><thead><tr><th>Ref</th><th>Risk type</th><th>Risk description</th><th class="ctr">Inh.</th><th class="ctr">Rating</th><th class="ctr">Control</th><th class="ctr">Resid.</th><th class="ctr">Rating</th><th class="ctr">Post-rem.</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

/* ---------- CRCA risk editor (with risk type) ---------- */
let _re={};
function editRisk(cid,rid){
  const c=DB.crcas.find(x=>x.id===cid);if(!c)return;const locked=!((c.status==='draft')&&can('editRisks'));
  const r=rid?c.risks.find(x=>x.id===rid):null;
  _re=r?JSON.parse(JSON.stringify(r)):{id:null,ref:nextRef(c.risks),riskType:'AML/CTF',description:'',regs:'',policies:'',likelihood:3,impact:3,controlsDesc:'',controlsComment:'',controlRating:3,postLikelihood:2,postImpact:2,recommendation:'',owner:'',actionsTaken:'',finalResidual:2,evidence:[]};
  if(!_re.evidence)_re.evidence=[];
  const sel=(id,opts,val,dis)=>`<select id="${id}" ${dis?'disabled':''} onchange="updateRiskLive()">${opts.map(o=>`<option value="${o[1]}" ${(+val)===o[1]?'selected':''}>${esc(o[0])} (${o[1]})</option>`).join('')}</select>`;
  const selT=(id,val,dis)=>`<select id="${id}" ${dis?'disabled':''}>${RISK_TYPES.map(t=>`<option ${val===t?'selected':''}>${esc(t)}</option>`).join('')}</select>`;
  const ta=(id,val,ph,dis)=>`<textarea id="${id}" ${dis?'disabled':''} placeholder="${esc(ph)}">${esc(val||'')}</textarea>`;
  const inp=(id,val,ph,dis)=>`<input type="text" id="${id}" value="${esc(val||'')}" placeholder="${esc(ph)}" ${dis?'disabled':''}>`;
  modal(`<div class="modal wide" onclick="event.stopPropagation()">
    <div class="modal-head"><div><h3>${locked?'View':rid?'Edit':'Add'} risk ${esc(_re.ref)}</h3><div class="mh-sub">${esc(c.name)} \u00b7 ${esc(c.scope||'')}</div></div><button class="x-btn" onclick="closeModal()">\u00d7</button></div>
    <div class="modal-body">
      <div class="f-row three" style="grid-template-columns:110px 190px 1fr">
        <div class="field"><label>Reference</label>${inp('r_ref',_re.ref,'R-001',locked)}</div>
        <div class="field"><label>Risk type <span class="req">*</span></label>${selT('r_type',_re.riskType,locked)}</div>
        <div class="field"><label>Risk description <span class="req">*</span></label>${ta('r_desc',_re.description,'Describe the compliance risk\u2026',locked)}</div>
      </div>
      <div class="f-row"><div class="field"><label>Regulatory requirements</label>${ta('r_regs',_re.regs,'Applicable laws / regulator instructions\u2026',locked)}</div>
        <div class="field"><label>Relevant policies &amp; procedures</label>${ta('r_pol',_re.policies,'Internal policy references\u2026',locked)}</div></div>
      <div style="font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--gold-d);font-weight:700;margin:6px 0 10px">1 · Inherent risk</div>
      <div class="f-row three"><div class="field"><label>Likelihood</label>${sel('r_L',LIKELIHOOD,_re.likelihood,locked)}</div><div class="field"><label>Impact</label>${sel('r_I',IMPACT,_re.impact,locked)}</div><div class="field"><label>Inherent rating</label><div id="r_inh" class="ratingPill"></div></div></div>
      <div style="font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--gold-d);font-weight:700;margin:6px 0 10px">2 · Controls &amp; residual risk</div>
      <div class="f-row"><div class="field"><label>Current controls</label>${ta('r_cdesc',_re.controlsDesc,'Describe controls in place\u2026',locked)}</div><div class="field"><label>Assessment of controls</label>${ta('r_ccom',_re.controlsComment,'Effectiveness commentary\u2026',locked)}</div></div>
      <div class="f-row three"><div class="field"><label>Control rating</label>${sel('r_cr',CONTROL,_re.controlRating,locked)}</div><div class="field"><label>Likelihood (post-control)</label>${sel('r_pL',LIKELIHOOD,_re.postLikelihood,locked)}</div><div class="field"><label>Impact (post-control)</label>${sel('r_pI',IMPACT,_re.postImpact,locked)}</div></div>
      <div class="field"><label>Residual rating</label><div id="r_res" class="ratingPill"></div></div>
      <div style="font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--gold-d);font-weight:700;margin:6px 0 10px">3 · Remediation</div>
      <div class="field"><label>Compliance recommendation</label>${ta('r_rec',_re.recommendation,'Recommended action to mitigate residual risk\u2026',locked)}</div>
      <div class="f-row"><div class="field"><label>Action owner</label>${inp('r_owner',_re.owner,'e.g. IT \u00b7 Business \u00b7 Compliance',locked)}</div><div class="field"><label>Post-remediation residual</label>${sel('r_fin',RESID5,_re.finalResidual,locked)}</div></div>
      <div class="field"><label>Actions taken</label>${ta('r_act',_re.actionsTaken,'Remediation actions completed\u2026',locked)}</div>
      <div style="font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--gold-d);font-weight:700;margin:10px 0 8px">Evidence &amp; supporting documents</div>
      <div class="field"><div class="hint" style="margin-bottom:7px">Attach the policy, procedure or other document referenced above (stored locally in this browser).</div>
        <div id="r_evid">${evidenceList(_re.evidence,'risk',locked)}</div>
        ${locked?'':`<label class="dropzone" style="margin-top:8px">${clipIconMini()} Click to attach a document<input type="file" style="display:none" multiple onchange="addEvidence('risk',event)"></label>`}</div>
    </div>
    <div class="modal-foot"><span style="font-size:11.5px;color:var(--faint)">Risk = (Likelihood + Impact) \u00f7 2</span>
      <div style="display:flex;gap:9px"><button class="btn ghost" onclick="closeModal()">${locked?'Close':'Cancel'}</button>${locked?'':`<button class="btn gold" onclick="saveRisk('${cid}')">${rid?'Save changes':'Add risk'}</button>`}</div></div></div>`);
  updateRiskLive();
}
function updateRiskLive(){const L=+$('#r_L').value,I=+$('#r_I').value,pL=+$('#r_pL').value,pI=+$('#r_pI').value;const ih=(L+I)/2,rs=(pL+pI)/2;
  $('#r_inh').innerHTML=Lz`${fmt(ih)} ${ragBadge(bandCRCA(ih))}`;
  $('#r_res').innerHTML=Lz`${fmt(rs)} ${ragBadge(bandCRCA(rs))} <span style="font-weight:400;color:var(--faint);font-family:var(--sans);font-size:11.5px">\u0394 ${(ih-rs>=0?'\u2212':'+')}${fmt(Math.abs(ih-rs))} vs inherent</span>`;}
function saveRisk(cid){const c=DB.crcas.find(x=>x.id===cid);const desc=$('#r_desc').value.trim();if(!desc){toast('Risk description is required','warn');return;}
  const rec={ref:$('#r_ref').value.trim()||nextRef(c.risks),riskType:$('#r_type').value,description:desc,regs:$('#r_regs').value.trim(),policies:$('#r_pol').value.trim(),likelihood:+$('#r_L').value,impact:+$('#r_I').value,controlsDesc:$('#r_cdesc').value.trim(),controlsComment:$('#r_ccom').value.trim(),controlRating:+$('#r_cr').value,postLikelihood:+$('#r_pL').value,postImpact:+$('#r_pI').value,recommendation:$('#r_rec').value.trim(),owner:$('#r_owner').value.trim(),actionsTaken:$('#r_act').value.trim(),finalResidual:+$('#r_fin').value,evidence:_re.evidence||[]};
  if(_re.id){Object.assign(c.risks.find(r=>r.id===_re.id),rec);toast('Risk updated','ok');}else{c.risks.push(Object.assign({id:uid('r')},rec));toast('Risk added','ok');}
  c.modified=now();save();closeModal();renderCRCADetail(cid);}
function delRisk(cid,rid){const c=DB.crcas.find(x=>x.id===cid);const r=c.risks.find(x=>x.id===rid);confirmModal('Delete risk',`Remove <b>${esc(r.ref)}</b> from this assessment?`,'Delete',()=>{c.risks=c.risks.filter(x=>x.id!==rid);c.modified=now();save();closeModal();renderCRCADetail(cid);toast('Risk removed','ok');});}
function crcaEditHeader(id){const c=DB.crcas.find(x=>x.id===id);_ce={id:c.id,name:c.name,scope:c.scope,assessor:c.assessor,objective:c.objective};crcaHeaderModal('Edit assessment details',c.status==='final'?'Save &amp; re-open':'Save');}
function submitCRCA(id){const c=DB.crcas.find(x=>x.id===id);if(!c.risks.length){toast('Add at least one risk before submitting','warn');return;}
  confirmModal('Submit for approval',`Submit <b>${esc(c.name)}</b> (v${c.version||1}) to the MLRO / DMLRO for approval? It becomes read-only until approved or returned. Only the MLRO / DMLRO can assign the final rating.`,'Submit',()=>{c.status='submitted';c.submittedBy=DB.currentUserId;c.submittedAt=now();c.modified=now();c.history=c.history||[];c.history.push({version:c.version||1,at:now(),by:curUser().name,action:'Submitted to MLRO / DMLRO for approval.'});save();closeModal();renderCRCADetail(id);toast('Submitted for approval','ok');},'gold');}
function approveCRCA(id){const c=DB.crcas.find(x=>x.id===id);if(!can('approve')){toast('Only MLRO / DMLRO can approve','err');return;}if(!c.risks.length){toast('Add at least one risk first','warn');return;}
  confirmModal('Approve &amp; finalise',`As MLRO / DMLRO, approve <b>${esc(c.name)}</b> (v${c.version||1})? This assigns the final ratings, locks the assessment and records it in the audit trail. Mitigation work items can then be raised.`,'Approve & finalise',()=>{c.status='final';c.finalizedAt=now();c.approvedBy=DB.currentUserId;c.approvedByName=curUser().name;c.modified=now();c.history=c.history||[];c.history.push({version:c.version||1,at:now(),by:curUser().name+' (MLRO)',action:'Approved; final ratings assigned; assessment finalised and diarised.'});save();closeModal();renderCRCADetail(id);toast('Approved & finalised','ok');},'gold');}
function returnCRCA(id){const c=DB.crcas.find(x=>x.id===id);modal(`<div class="modal" style="max-width:480px" onclick="event.stopPropagation()"><div class="modal-head"><h3>Return to Compliance</h3><button class="x-btn" onclick="closeModal()">\u00d7</button></div><div class="modal-body"><p style="margin:0 0 12px;color:var(--text)">Return <b>${esc(c.name)}</b> to Compliance for amendment. Add a note for the team.</p><div class="field"><label>Reason / note</label><textarea id="ret_note" placeholder="What needs to change before approval\u2026"></textarea></div></div><div class="modal-foot"><span></span><div style="display:flex;gap:9px"><button class="btn ghost" onclick="closeModal()">Cancel</button><button class="btn" onclick="doReturnCRCA('${id}')">${back()} Return</button></div></div></div>`);}
function doReturnCRCA(id){const c=DB.crcas.find(x=>x.id===id);const note=$('#ret_note').value.trim();c.status='draft';c.modified=now();c.history.push({version:c.version||1,at:now(),by:curUser().name+' (MLRO)',action:'Returned to Compliance'+(note?': '+note:'.')});save();closeModal();renderCRCADetail(id);toast('Returned to Compliance','ok');}
function reopenCRCA(id){const c=DB.crcas.find(x=>x.id===id);confirmModal('Re-open assessment',`Re-opening creates version <b>v${(c.version||1)+1}</b> for amendment. The approved v${c.version||1} remains in history. Continue?`,'Re-open',()=>{c.version=(c.version||1)+1;c.status='draft';c.modified=now();c.history.push({version:c.version,at:now(),by:curUser().name,action:'Re-opened for amendment.'});save();closeModal();renderCRCADetail(id);toast('Re-opened as v'+c.version,'ok');});}
function crcaHistory(id){const c=DB.crcas.find(x=>x.id===id);const items=(c.history||[]).slice().reverse().map(h=>`<div class="ver-item"><div class="vdot"></div><div><div><b>Version ${h.version}</b> \u2014 ${esc(h.action)}</div><div class="vmuted">${fmtDateTime(h.at)} \u00b7 ${esc(h.by||'\u2014')}</div></div></div>`).join('');
  modal(`<div class="modal" onclick="event.stopPropagation()"><div class="modal-head"><div><h3>Audit trail</h3><div class="mh-sub">${esc(c.name)} \u00b7 diarised history</div></div><button class="x-btn" onclick="closeModal()">\u00d7</button></div><div class="modal-body">${items||'<p style="color:var(--muted)">No history recorded.</p>'}</div><div class="modal-foot"><span style="font-size:11.5px;color:var(--faint)">Current v${c.version||1} \u00b7 ${c.status==='final'?'Finalised':'Draft'}</span><button class="btn ghost" onclick="closeModal()">Close</button></div></div>`);}

/* ====================== CRCA REPORT ====================== */
function renderCRCAReport(id){
  const c=DB.crcas.find(x=>x.id===id);if(!c)return go('crca');
  const inhM={},resM={};for(let i=1;i<=5;i++){inhM[i]={};resM[i]={};for(let l=1;l<=5;l++){inhM[i][l]=0;resM[i][l]=0;}}
  const inhC={Low:0,Medium:0,High:0},resC={Low:0,Medium:0,High:0};
  const byType={};RISK_TYPES.forEach(t=>byType[t]={n:0,High:0});
  c.risks.forEach(r=>{inhM[r.impact][r.likelihood]++;resM[r.postImpact][r.postLikelihood]++;inhC[bandCRCA(inherent(r))]++;resC[bandCRCA(residual(r))]++;const t=r.riskType||'Others';byType[t]=byType[t]||{n:0,High:0};byType[t].n++;if(residual(r)>2)byType[t].High++;});
  const migr=c.risks.map(r=>({label:r.ref,from:inherent(r),to:residual(r)}));
  const open=c.risks.filter(r=>residual(r)>2);
  const cleared=inhC.High-resC.High;
  const crMap={5:'Strong',4:'Adequate',3:'Needs improvement',2:'Unsatisfactory',1:'None'};
  const ctrl={};c.risks.forEach(r=>{const k=crMap[r.controlRating];ctrl[k]=(ctrl[k]||0)+1;});
  const typesUsed=Object.keys(byType).filter(t=>byType[t].n>0);
  const nR=c.risks.length||1;
  const avgInh=c.risks.reduce((a,r)=>a+inherent(r),0)/nR, avgRes=c.risks.reduce((a,r)=>a+residual(r),0)/nR;
  const weakCtrl=c.risks.filter(r=>(+r.controlRating||0)<=2).length, strongCtrl=c.risks.filter(r=>(+r.controlRating||0)>=4).length;
  const wisC=(DB.workItems||[]).filter(w=>w.crcaId===c.id), wiOpenC=wisC.filter(w=>w.status!=='closed').length;
  const topType=typesUsed.map(t=>({t,n:byType[t].n})).sort((a,b)=>b.n-a.n)[0];
  const pctR=n=>Math.round(n/nR*100);
  const execC=`
    <p style="margin:0 0 12px">This Compliance Risk &amp; Control Assessment evaluates <b>${c.risks.length}</b> compliance risk${c.risks.length!==1?'s':''} associated with <b>${esc(c.name)}</b>${c.scope?` within the ${esc(c.scope)} scope`:''}. The risks span ${typesUsed.length} risk type${typesUsed.length!==1?'s':''}${topType?`, concentrated in <b>${esc(topType.t)}</b> (${topType.n} of ${c.risks.length})`:''}. Each risk is rated for likelihood and impact before controls (inherent) and after the controls currently in place (residual), with the difference quantifying the mitigating effect of the control environment.</p>
    <p style="margin:0 0 12px">Before controls, the assessment carries an average inherent rating of <b>${fmt(avgInh)} / 5.00</b> (${bandCRCA(avgInh)}), comprising <b style="color:${RAGC.High}">${inhC.High} High</b> (${pctR(inhC.High)}%), <b style="color:${RAGC.Medium}">${inhC.Medium} Medium</b> and <b style="color:${RAGC.Low}">${inhC.Low} Low</b> exposures. After applying current controls the residual profile improves to an average of <b>${fmt(avgRes)} / 5.00</b> (${bandCRCA(avgRes)}): <b style="color:${RAGC.High}">${resC.High} High</b> (${pctR(resC.High)}%), <b style="color:${RAGC.Medium}">${resC.Medium} Medium</b> and <b style="color:${RAGC.Low}">${resC.Low} Low</b>${cleared>0?`, clearing <b>${cleared}</b> exposure${cleared!==1?'s':''} from the High band`:''}. Control effectiveness is strong or adequate for <b>${strongCtrl}</b> risk${strongCtrl!==1?'s':''}${weakCtrl?`, while <b>${weakCtrl}</b> rel${weakCtrl!==1?'y':'ies'} on controls rated unsatisfactory or absent`:''}.</p>
    <p style="margin:0 0 12px">${open.length?`<b>${open.length}</b> residual exposure${open.length!==1?'s':''} (${pctR(open.length)}% of the assessment) remain above the Low band and require tracked remediation: <b>${open.slice(0,6).map(r=>esc(r.ref)).join(', ')}</b>${open.length>6?` and ${open.length-6} other${open.length-6!==1?'s':''}`:''}. ${wisC.length?`${wisC.length} mitigation work item${wisC.length!==1?'s have':' has'} been raised in the Risk Mitigation Register${wiOpenC?`, of which ${wiOpenC} remain${wiOpenC!==1?'':'s'} open.`:' and all are closed.'}`:`No mitigation work items have yet been raised against these exposures; each should be assigned and tracked to closure.`}`:`All residual exposures are contained within the Low band, indicating the current control environment is operating commensurately with the assessed risks.`}</p>
    <p style="margin:0">Conclusion: the control environment ${cleared>0?'materially reduces':'is assessed to manage'} the inherent risk of ${esc(c.name)}${open.length?', though residual exposure is not fully eliminated':''}. ${weakCtrl?`Priority should be given to strengthening the ${weakCtrl} control${weakCtrl!==1?'s':''} rated unsatisfactory or absent. `:''}Recommended actions: (1) complete the remediation items within their target dates; (2) independently validate the design and operating effectiveness of key controls; and (3) re-perform this assessment at the next scheduled cycle or on any material change. ${c.status==='final'?`This assessment was approved by ${esc(c.approvedByName||userName(c.approvedBy)||'the MLRO / DMLRO')} and the ratings are final.`:`This assessment is at <b>${c.status==='submitted'?'submitted (awaiting MLRO / DMLRO approval)':'draft'}</b> status; ratings are provisional pending approval.`}</p>`;
  const execCAr=`
    <p style="margin:0 0 12px">يقيّم تقييم مخاطر الالتزام والضوابط هذا عدد <b>${c.risks.length}</b> من مخاطر الالتزام المرتبطة بـ <b>${esc(c.name)}</b>${c.scope?` ضمن نطاق ${esc(c.scope)}`:''}. وتغطّي هذه المخاطر ${typesUsed.length} من أنواع المخاطر${topType?`، وتتركّز في <b>${esc(topType.t)}</b> (${topType.n} من ${c.risks.length})`:''}. ويُقيَّم كل خطر من حيث الاحتمال والأثر قبل الضوابط (كامن) وبعد الضوابط القائمة (متبقٍّ)، ويعكس الفارق بينهما الأثر المخفِّف لبيئة الضوابط.</p>
    <p style="margin:0 0 12px">قبل تطبيق الضوابط، يبلغ متوسط التصنيف الكامن <b>${fmt(avgInh)} / 5.00</b> (${L(bandCRCA(avgInh))})، ويتألف من <b style="color:${RAGC.High}">${inhC.High} مرتفع</b> (${pctR(inhC.High)}٪) و<b style="color:${RAGC.Medium}">${inhC.Medium} متوسط</b> و<b style="color:${RAGC.Low}">${inhC.Low} منخفض</b>. وبعد تطبيق الضوابط الحالية يتحسّن الملف المتبقي إلى متوسط <b>${fmt(avgRes)} / 5.00</b> (${L(bandCRCA(avgRes))}): <b style="color:${RAGC.High}">${resC.High} مرتفع</b> (${pctR(resC.High)}٪) و<b style="color:${RAGC.Medium}">${resC.Medium} متوسط</b> و<b style="color:${RAGC.Low}">${resC.Low} منخفض</b>${cleared>0?`، مع إزالة <b>${cleared}</b> من التعرّضات من الفئة المرتفعة`:''}. وتُقيَّم فعالية الضوابط بأنها قوية أو كافية لعدد <b>${strongCtrl}</b> من المخاطر${weakCtrl?`، بينما يعتمد <b>${weakCtrl}</b> منها على ضوابط مُقيّمة بأنها غير مُرضية أو غائبة`:''}.</p>
    <p style="margin:0 0 12px">${open.length?`لا يزال <b>${open.length}</b> من التعرّضات المتبقية (${pctR(open.length)}٪ من التقييم) أعلى من الفئة المنخفضة ويتطلب معالجة متابَعة: <b>${open.slice(0,6).map(r=>esc(r.ref)).join('، ')}</b>${open.length>6?` و${open.length-6} غيرها`:''}. ${wisC.length?`تم رفع ${wisC.length} من بنود المعالجة في سجل معالجة المخاطر${wiOpenC?`، لا يزال ${wiOpenC} منها مفتوحاً.`:` وجميعها مغلقة.`}`:`لم تُرفع بعد أي بنود معالجة لهذه التعرّضات؛ وينبغي تعيين كل منها ومتابعته حتى الإغلاق.`}`:`جميع التعرّضات المتبقية ضمن الفئة المنخفضة، ما يشير إلى أن بيئة الضوابط الحالية تعمل بما يتناسب مع المخاطر المُقيّمة.`}</p>
    <p style="margin:0">الخلاصة: ${cleared>0?'تُخفّض بيئة الضوابط بشكل جوهري':'تُدير بيئة الضوابط'} المخاطر الكامنة لـ ${esc(c.name)}${open.length?'، وإن لم يُزَل التعرّض المتبقي بالكامل':''}. ${weakCtrl?`وينبغي إعطاء الأولوية لتعزيز <b>${weakCtrl}</b> من الضوابط المُقيّمة بأنها غير مُرضية أو غائبة. `:''}الإجراءات الموصى بها: (1) إنجاز بنود المعالجة ضمن تواريخها المستهدفة؛ (2) التحقق المستقل من تصميم الضوابط الرئيسية وفعالية تشغيلها؛ (3) إعادة تنفيذ هذا التقييم في الدورة المجدولة التالية أو عند أي تغيير جوهري. ${c.status==='final'?`وقد اعتمد هذا التقييم ${esc(c.approvedByName||userName(c.approvedBy)||'MLRO / DMLRO')} والتصنيفات نهائية.`:`هذا التقييم في حالة <b>${c.status==='submitted'?'مُقدَّم (بانتظار اعتماد MLRO / DMLRO)':'مسودة'}</b>؛ والتصنيفات مبدئية بانتظار الاعتماد.`}</p>`;
  const ts=now();
  app().innerHTML=Lz`
  <div class="crumb no-print"><a onclick="go('crca')">CRCA Register</a> ${chev()} <a onclick="go('crcaDetail','${c.id}')">${esc(c.name)}</a> ${chev()} <span>Report</span></div>
  <div class="page-head no-print"><div><div class="eyebrow">Control Assurance Report</div><h1>${esc(c.name)} \u2014 CRCA Report</h1></div>
    <div class="head-actions"><button class="btn" onclick="go('crcaDetail','${c.id}')">${back()} Back</button>${can('export')?`<button class="btn gold" onclick="exportExcelCRCA('${c.id}')">${xlsIcon()} Export Excel</button><button class="btn" onclick="exportCRCACsv('${c.id}')">${csvIcon()} CSV</button>`:''}<button class="btn primary" onclick="window.print()">${printIcon()} Print / Save PDF</button></div></div>
  <div class="report">
    <div class="rep-band"><div class="rb-eyebrow">${esc(DB.meta.institution)} \u00b7 Compliance Risk &amp; Control Assessment</div><h2>${esc(c.name)}</h2>
      <div class="rb-meta"><div>Scope<b>${esc(c.scope||'\u2014')}</b></div><div>Assessor<b>${esc(c.assessor||'\u2014')}</b></div><div>Status<b>${c.status==='final'?'Finalised':'Draft'} \u00b7 v${c.version||1}</b></div><div>Risks<b>${c.risks.length}</b></div>${c.finalizedAt?`<div>Finalised<b>${fmtDate(c.finalizedAt)}</b></div>`:''}<div>Generated<b>${fmtDateTime(ts)}</b></div></div></div>
    ${c.objective?`<div class="rep-section"><h3>Objective</h3><div class="exec-narr">${esc(c.objective)}</div></div>`:''}
    <div class="rep-section"><h3>Executive summary</h3><div class="rs-sub">Prepared for the Risk &amp; Compliance Committee</div>
      <div class="exec-narr">${isAr()?execCAr:execC}</div></div>
    <div class="rep-section"><h3>Inherent vs residual heat map</h3><div class="rs-sub">Likelihood (x) \u00d7 Impact (y), 5\u00d75 \u2014 cell figures show risk counts</div>
      <div class="chart-grid"><div class="chart-box"><h4>Inherent</h4><div class="cb-sub">Before controls</div>${heat5(inhM)}</div><div class="chart-box"><h4>Residual</h4><div class="cb-sub">After controls</div>${heat5(resM)}</div></div></div>
    <div class="rep-section"><h3>Risk migration &amp; profile</h3><div class="rs-sub">Movement from inherent to residual, and breakdown by type</div>
      <div class="chart-grid">
        <div class="chart-box"><h4>Inherent \u2192 residual</h4><div class="cb-sub">Each line is one risk (1\u20135 scale)</div>${migrate2(migr)}</div>
        <div class="chart-box"><h4>Rating distribution</h4><div class="cb-sub">Count by band</div>
          <div style="margin:14px 0 8px"><div style="font-size:11px;color:var(--faint);font-weight:700;margin-bottom:6px">INHERENT</div>${ragBar(inhC)}</div>
          <div style="margin-bottom:12px"><div style="font-size:11px;color:var(--faint);font-weight:700;margin-bottom:6px">RESIDUAL</div>${ragBar(resC)}</div>${ragLegend()}
          <div class="divider"></div><div style="font-size:11px;color:var(--faint);font-weight:700;margin-bottom:8px">CONTROL EFFECTIVENESS</div>
          ${Object.keys(ctrl).map(k=>`<div style="display:flex;justify-content:space-between;font-size:12px;padding:3px 0"><span style="color:var(--muted)">${esc(k)}</span><b class="mono">${ctrl[k]}</b></div>`).join('')}</div>
      </div></div>
    <div class="rep-section"><h3>Risk type breakdown</h3><div class="rs-sub">Distribution of assessed risks and open residual exposures by type</div>
      <div class="tbl-wrap"><table class="grid"><thead><tr><th>Risk type</th><th class="num">Risks</th><th class="num">Open residual</th><th>Share</th></tr></thead>
        <tbody>${typesUsed.map(t=>`<tr><td><span class="type-chip">${esc(t)}</span></td><td class="num tnum">${byType[t].n}</td><td class="num tnum">${byType[t].High>0?`<b style="color:${RAGC.High}">${byType[t].High}</b>`:'0'}</td><td><div style="width:160px;height:8px;border-radius:4px;background:var(--line-2);overflow:hidden"><div style="height:100%;width:${(byType[t].n/c.risks.length*100).toFixed(0)}%;background:var(--ink-3)"></div></div></td></tr>`).join('')}</tbody></table></div></div>
    ${open.length?`<div class="rep-section"><h3>Remediation tracker</h3><div class="rs-sub">Residual exposures above appetite with owners and recommended actions</div>
      <div class="tbl-wrap"><table class="grid"><thead><tr><th>Ref</th><th>Type</th><th>Risk</th><th class="ctr">Residual</th><th>Recommendation</th><th>Owner</th></tr></thead>
        <tbody>${open.map(r=>`<tr><td><span class="ref-chip">${esc(r.ref)}</span></td><td><span class="type-chip">${esc(r.riskType||'\u2014')}</span></td><td style="max-width:220px;white-space:normal">${esc(clip(r.description,100))}</td><td class="ctr">${ragBadge(bandCRCA(residual(r)))}</td><td style="max-width:260px;white-space:normal;font-size:12px">${esc(clip(r.recommendation||'\u2014',150))}</td><td style="font-size:12px">${esc(r.owner||'\u2014')}</td></tr>`).join('')}</tbody></table></div></div>`:''}
    <div class="rep-section"><h3>Full risk &amp; control register</h3><div class="rs-sub">Complete assessment detail</div>
      <div class="tbl-wrap"><table class="grid"><thead><tr><th>Ref</th><th>Type</th><th>Risk</th><th class="ctr">L</th><th class="ctr">I</th><th class="ctr">Inh.</th><th class="ctr">Ctrl</th><th class="ctr">Resid.</th><th class="ctr">Rating</th><th class="ctr">Post-rem.</th></tr></thead>
        <tbody>${c.risks.map(r=>`<tr><td><span class="ref-chip">${esc(r.ref)}</span></td><td><span class="type-chip">${esc(r.riskType||'\u2014')}</span></td><td style="max-width:280px;white-space:normal">${esc(clip(r.description,120))}</td><td class="ctr tnum">${r.likelihood}</td><td class="ctr tnum">${r.impact}</td><td class="ctr tnum">${fmt(inherent(r))}</td><td class="ctr tnum">${r.controlRating}</td><td class="ctr tnum">${fmt(residual(r))}</td><td class="ctr">${ragBadge(bandCRCA(residual(r)))}</td><td class="ctr">${ragBadge(bandCRCA(+r.finalResidual||residual(r)))}</td></tr>`).join('')}</tbody></table></div></div>
    <div class="rep-section"><h3>Assessment sign-off</h3><div class="rs-sub">Roles and approval trail for this assessment</div>
      <div class="signoff">
        <div class="so"><div class="rl">Prepared by</div><b>${esc(c.assessor||userName(c.submittedBy)||'\u2014')}</b><span>Compliance${c.submittedAt?' \u00b7 '+fmtDate(c.submittedAt):''}</span></div>
        <div class="so"><div class="rl">Submitted for approval</div><b>${esc(c.submittedBy?userName(c.submittedBy):'\u2014')}</b><span>${c.submittedAt?fmtDate(c.submittedAt):'Pending submission'}</span></div>
        <div class="so"><div class="rl">Approved by (MLRO / DMLRO)</div><b>${esc(c.approvedByName||(c.approvedBy?userName(c.approvedBy):'\u2014'))}</b><span>${c.status==='final'&&c.finalizedAt?fmtDate(c.finalizedAt):'Pending approval'}</span></div>
      </div></div>
    <div class="rep-section" style="color:var(--faint);font-size:11px;line-height:1.6">Methodology \u2014 Risk = (Likelihood + Impact) \u00f7 2 on a 1\u20135 scale, assessed before (inherent) and after (residual) controls. Bands: Low \u2264 2; Medium 2\u20134; High \u2265 4. Control rating: 5 Strong \u2026 1 None.<br>Reference CRAU/CRCA/${esc(c.id.slice(-6).toUpperCase())} \u00b7 v${c.version||1} \u00b7 Generated ${fmtDateTime(ts)} \u00b7 Strictly private &amp; confidential \u00b7 Compliance Risk Assessment Universe.</div>
  </div>`;
}
function exportCRCACsv(id){const c=DB.crcas.find(x=>x.id===id);
  const h=['Ref','RiskType','Risk','Regulatory','Policies','Likelihood','Impact','Inherent','InherentRating','ControlsDesc','ControlsComment','ControlRating','PostLikelihood','PostImpact','Residual','ResidualRating','Recommendation','Owner','ActionsTaken','PostRemediation','PostRemediationRating'];
  const lines=[h.join(',')];
  c.risks.forEach(r=>{const ih=inherent(r),rs=residual(r);lines.push([r.ref,r.riskType,r.description,r.regs,r.policies,r.likelihood,r.impact,fmt(ih),bandCRCA(ih),r.controlsDesc,r.controlsComment,r.controlRating,r.postLikelihood,r.postImpact,fmt(rs),bandCRCA(rs),r.recommendation,r.owner,r.actionsTaken,r.finalResidual,bandCRCA(+r.finalResidual||rs)].map(csvCell).join(','));});
  download('CRCA_'+c.name.replace(/[^a-z0-9]+/gi,'_')+'_v'+(c.version||1)+'_'+stamp()+'.csv',lines.join('\n'),'text/csv');toast('CSV exported','ok');}

/* ====================== SETTINGS / DATA ====================== */
function openSettings(){
  modal(`<div class="modal" onclick="event.stopPropagation()"><div class="modal-head"><div><h3>Engagement settings</h3><div class="mh-sub">Institution details applied across reports.</div></div><button class="x-btn" onclick="closeModal()">\u00d7</button></div>
    <div class="modal-body"><div class="field"><label>Institution name</label><input type="text" id="s_inst" value="${esc(DB.meta.institution||'')}"></div>
      <div class="f-row"><div class="field"><label>Unit / function</label><input type="text" id="s_unit" value="${esc(DB.meta.unit||'')}"></div><div class="field"><label>Assessor / preparer</label><input type="text" id="s_assr" value="${esc(DB.meta.assessor||'')}"></div></div>
      <div class="f-row"><div class="field"><label>Reporting period</label><input type="text" id="s_period" value="${esc(DB.meta.period||'')}"></div><div class="field"><label>Risk appetite</label><select id="s_app">${['Low','Medium','High'].map(a=>`<option ${DB.meta.riskAppetite===a?'selected':''}>${a}</option>`).join('')}</select></div></div></div>
    <div class="modal-foot"><span></span><div style="display:flex;gap:9px"><button class="btn ghost" onclick="closeModal()">Cancel</button><button class="btn gold" onclick="saveSettings()">Save</button></div></div></div>`);
}
function saveSettings(){DB.meta.institution=$('#s_inst').value.trim();DB.meta.unit=$('#s_unit').value.trim();DB.meta.assessor=$('#s_assr').value.trim();DB.meta.period=$('#s_period').value.trim();DB.meta.riskAppetite=$('#s_app').value;save();closeModal();render();toast('Settings saved','ok');}
function openDataMenu(){
  modal(`<div class="modal" onclick="event.stopPropagation()"><div class="modal-head"><div><h3>Backup &amp; restore</h3><div class="mh-sub">Data is stored locally in this browser. Export a backup to move it or keep an audit copy.</div></div><button class="x-btn" onclick="closeModal()">\u00d7</button></div>
    <div class="modal-body"><div style="display:grid;gap:12px">
      <button class="btn" style="justify-content:flex-start" onclick="exportJSON()">${csvIcon()} Export full backup (JSON)</button>
      <label class="btn" style="justify-content:flex-start;cursor:pointer">${importIcon()} Import backup (JSON)<input type="file" accept="application/json" style="display:none" onchange="importJSON(event)"></label>
      <div class="divider"></div>
      <button class="btn danger" style="justify-content:flex-start" onclick="resetDemo()">${refreshIcon()} Restore demo data</button>
      <button class="btn danger" style="justify-content:flex-start" onclick="wipeAll()">${trash()} Clear everything</button></div>
      <p style="font-size:11.5px;color:var(--faint);margin-top:16px;line-height:1.6">This is a fully offline, self-contained tool \u2014 nothing leaves your device. For shared deployment, host the file-set on an internal server and use JSON export/import to consolidate registers.</p></div>
    <div class="modal-foot"><span></span><button class="btn ghost" onclick="closeModal()">Close</button></div></div>`);
}
function exportJSON(){download('CRAU_backup_'+stamp()+'.json',JSON.stringify(DB,null,2),'application/json');toast('Backup exported','ok');}
function importJSON(e){const f=e.target.files[0];if(!f)return;const rd=new FileReader();rd.onload=()=>{try{const d=JSON.parse(rd.result);if(!d.products||!d.crcas)throw 0;DB=d;migrate();save();closeModal();go('home');toast('Backup restored','ok');}catch(err){toast('Invalid backup file','err');}};rd.readAsText(f);}
function wipeAll(){confirmModal('Clear everything','This permanently deletes all products, assessments and the risk model from this browser. Export a backup first if needed. Continue?','Clear all',()=>{DB={meta:DB.meta,model:defaultModel(),products:[],crcas:[]};save();closeModal();go('home');toast('All data cleared','warn');});}

/* ====================== INIT (deferred to end of file) ====================== */

/* ============================================================
   v3 — RBAC UI, work items, mitigation register, evidence, Excel
   ============================================================ */
/* extra icons */
function flagIcon(){return '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"/><line x1="4" y1="22" x2="4" y2="15"/></svg>';}
function clipIconMini(){return '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21.44 11.05l-9.19 9.19a6 6 0 0 1-8.49-8.49l9.19-9.19a4 4 0 0 1 5.66 5.66l-9.2 9.19a2 2 0 0 1-2.83-2.83l8.49-8.48"/></svg>';}
function sendIcon(){return '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>';}
function xlsIcon(){return '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M9 13l3 3m0-3l-3 3"/></svg>';}
function userPlusIcon(){return '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><line x1="19" y1="8" x2="19" y2="14"/><line x1="22" y1="11" x2="16" y2="11"/></svg>';}

/* ---------- user menu (switch active user) ---------- */
function userMenu(){
  const cur=curUser();
  modal(`<div class="modal" style="max-width:380px" onclick="event.stopPropagation()">
    <div class="modal-head"><div><h3>Account</h3></div><button class="x-btn" onclick="closeModal()">\u00d7</button></div>
    <div class="modal-body"><div style="display:flex;align-items:center;gap:12px;margin-bottom:6px">
      <span class="ua" style="width:44px;height:44px;border-radius:50%;background:var(--gold);color:#102739;display:flex;align-items:center;justify-content:center;font-weight:700;font-size:18px">${esc((cur.name||'?').slice(0,1))}</span>
      <div><div style="font-size:15px;font-weight:600;color:var(--ink)">${esc(cur.name)}</div><div style="font-size:12px;color:var(--muted)">${esc(cur.title||'')} \u00b7 <span class="role-pill ${cur.role}" style="padding:1px 7px;font-size:10px">${esc(ROLES[cur.role]?ROLES[cur.role].short:cur.role)}</span></div><div style="font-size:11.5px;color:var(--faint);margin-top:3px">ID: ${esc(cur.username||'')}</div></div></div></div>
    <div class="modal-foot"><div>${can('manageUsers')?`<button class="btn ghost sm" onclick="closeModal();go('users')">${userPlusIcon()} Manage users</button>`:''}</div>
      <button class="btn" onclick="logout()">${logoutIcon()} Sign out</button></div></div>`);
}
function logoutIcon(){return '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>';}

/* ---------- users admin ---------- */
function renderUsers(){
  if(!can('manageUsers')){toast('Administrator access required','warn');return go('home');}
  const rows=(DB.users||[]).map(u=>`<tr>
    <td><div style="display:flex;align-items:center;gap:10px"><span class="ua" style="width:34px;height:34px;border-radius:50%;background:var(--ink-3);color:#fff;display:flex;align-items:center;justify-content:center;font-weight:700">${esc((u.name||'?').slice(0,1))}</span><div><div class="cell-name">${esc(u.name)}${u.id===DB.currentUserId?' <span style="font-size:10px;color:var(--gold-d)">(you)</span>':''}</div><div class="cell-sub">ID: <b style="color:var(--ink-3)">${esc(u.username||'')}</b>${u.title?' \u00b7 '+esc(u.title):''}</div></div></div></td>
    <td><span class="role-pill ${u.role}">${esc(ROLES[u.role]?ROLES[u.role].short:u.role)}</span></td>
    <td class="ctr">${u.active!==false?'<span class="wi-status wi-closed" style="background:#E2F1EB">Active</span>':'<span class="wi-status" style="background:#EEF2F6;color:#566676">Disabled</span>'}</td>
    <td class="num tnum">${Object.values(u.privileges||{}).filter(Boolean).length}</td>
    <td><div class="row-actions"><button class="mini-btn" title="Edit" onclick="editUser('${u.id}')">${pencil()}</button>${u.id!==DB.currentUserId&&(DB.users||[]).filter(x=>x.role==='MLRO'&&x.active!==false).length>1||u.role!=='MLRO'?`<button class="mini-btn del" title="Delete" onclick="delUser('${u.id}')">${trash()}</button>`:''}</div></td></tr>`).join('');
  app().innerHTML=Lz`
  <div class="page-head"><div><div class="eyebrow">Administration</div><h1>Users &amp; access</h1>
    <p>Create users, assign one of three roles and tune their privileges. Roles set sensible defaults; the administrator can override any privilege per user.</p></div>
    <div class="head-actions"><button class="btn" onclick="go('home')">${back()} Home</button><button class="btn gold" onclick="editUser()">${userPlusIcon()} Add user</button></div></div>
  <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-bottom:18px">
    ${Object.keys(ROLES).map(rk=>`<div class="card card-pad"><div style="display:flex;align-items:center;gap:9px;margin-bottom:7px"><span class="role-pill ${rk}">${esc(ROLES[rk].short)}</span></div><div style="font-size:12.5px;color:var(--muted);line-height:1.55">${esc(ROLES[rk].desc)}</div></div>`).join('')}
  </div>
  <div class="tbl-wrap"><table class="grid"><thead><tr><th>User</th><th>Role</th><th class="ctr">Status</th><th class="num">Privileges</th><th></th></tr></thead><tbody>${rows}</tbody></table></div>`;
}
let _ue={};
function editUser(id){
  const u=id?DB.users.find(x=>x.id===id):null;
  _ue=u?JSON.parse(JSON.stringify(u)):{id:null,name:'',username:'',password:'',email:'',title:'',role:'Compliance',active:true,privileges:Object.assign({},ROLES.Compliance.priv)};
  const privBoxes=Object.keys(PRIV_LABELS).map(k=>`<label><input type="checkbox" id="pv_${k}" ${_ue.privileges[k]?'checked':''} onchange="_ue.privileges['${k}']=this.checked"> ${esc(PRIV_LABELS[k])}</label>`).join('');
  modal(`<div class="modal" onclick="event.stopPropagation()">
    <div class="modal-head"><div><h3>${id?'Edit':'New'} user</h3><div class="mh-sub">Assign credentials and a role, then fine-tune privileges if needed.</div></div><button class="x-btn" onclick="closeModal()">\u00d7</button></div>
    <div class="modal-body">
      <div class="f-row"><div class="field"><label>Full name <span class="req">*</span></label><input type="text" id="u_name" value="${esc(_ue.name)}" placeholder="e.g. Omar Haddad"></div>
        <div class="field"><label>Job title</label><input type="text" id="u_title" value="${esc(_ue.title||'')}" placeholder="e.g. Compliance Officer"></div></div>
      <div class="f-row"><div class="field"><label>User ID <span class="req">*</span></label><input type="text" id="u_username" value="${esc(_ue.username||'')}" placeholder="e.g. CMP3" autocomplete="off"></div>
        <div class="field"><label>Email</label><input type="text" id="u_email" value="${esc(_ue.email||'')}" placeholder="name@bank.example"></div></div>
      <div class="f-row"><div class="field"><label>${id?'Reset password':'Password'} ${id?'':'<span class="req">*</span>'}</label><input type="text" id="u_password" value="${esc(id?'':(_ue.password||''))}" placeholder="${id?'Leave blank to keep current':'Set a password'}" autocomplete="off"></div>
        <div class="field"><label>Role <span class="req">*</span></label><select id="u_role" onchange="applyRoleDefaults(this.value)">${Object.keys(ROLES).map(r=>`<option value="${r}" ${_ue.role===r?'selected':''}>${esc(ROLES[r].label)}</option>`).join('')}</select></div></div>
      <div class="field"><label style="display:flex;align-items:center;gap:8px"><input type="checkbox" id="u_active" ${_ue.active!==false?'checked':''} style="width:15px;height:15px;accent-color:var(--gold-d)"> Active (can sign in)</label></div>
      <div class="divider"></div>
      <div style="font-size:11px;letter-spacing:.14em;text-transform:uppercase;color:var(--gold-d);font-weight:700;margin-bottom:4px">Privileges</div>
      <div class="priv-grid" id="privGrid">${privBoxes}</div>
    </div>
    <div class="modal-foot"><span style="font-size:11.5px;color:var(--faint)">Changing role resets privileges to its defaults</span><div style="display:flex;gap:9px"><button class="btn ghost" onclick="closeModal()">Cancel</button><button class="btn gold" onclick="saveUser('${id||''}')">${id?'Save changes':'Create user'}</button></div></div></div>`);
}
function applyRoleDefaults(role){_ue.role=role;_ue.privileges=Object.assign({},ROLES[role].priv);Object.keys(PRIV_LABELS).forEach(k=>{const el=$('#pv_'+k);if(el)el.checked=!!_ue.privileges[k];});}
function saveUser(id){const name=$('#u_name').value.trim();const username=$('#u_username').value.trim();const pw=$('#u_password').value;
  if(!name){toast('Name is required','warn');return;}
  if(!username){toast('User ID is required','warn');return;}
  const clash=(DB.users||[]).find(u=>u.id!==id&&(u.username||'').toLowerCase()===username.toLowerCase());
  if(clash){toast('That User ID is already taken','warn');return;}
  if(!id&&!pw){toast('Set a password for the new user','warn');return;}
  const rec={name,username,title:$('#u_title').value.trim(),email:$('#u_email').value.trim(),role:$('#u_role').value,active:$('#u_active').checked,privileges:_ue.privileges};
  if(id){const u=DB.users.find(u=>u.id===id);Object.assign(u,rec);if(pw)u.password=pw;toast(pw?'User updated \u00b7 password reset':'User updated','ok');}
  else{DB.users.push(Object.assign({id:uid('u'),created:now(),password:pw},rec));toast('User created','ok');}
  save();closeModal();renderUsers();
}
function delUser(id){const u=DB.users.find(x=>x.id===id);if(u.role==='MLRO'&&DB.users.filter(x=>x.role==='MLRO'&&x.active!==false).length<=1){toast('At least one active MLRO / DMLRO is required','err');return;}
  confirmModal('Delete user',`Remove <b>${esc(u.name)}</b>? Work items assigned to them will remain but show as unassigned.`,'Delete',()=>{DB.users=DB.users.filter(x=>x.id!==id);save();closeModal();renderUsers();toast('User removed','ok');});}

/* ---------- evidence component ---------- */
const MAX_EVID=2*1024*1024;
function fileIcon(){return '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>';}
function evidenceList(arr,ctx,locked){arr=arr||[];if(!arr.length)return `<div style="font-size:12px;color:var(--faint);padding:2px 0">No documents attached.</div>`;
  return arr.map((e,i)=>`<div class="evid"><span class="ei">${fileIcon()}</span><span class="en"><b>${esc(e.name)}</b><small>${e.size?(Math.round(e.size/1024)+' KB'):''}${e.by?' \u00b7 '+esc(userName(e.by)):''}${e.at?' \u00b7 '+fmtDate(e.at):''}</small></span><a href="${e.data}" download="${esc(e.name)}">Download</a>${locked?'':`<button class="mini-btn del" title="Remove" onclick="removeEvidence('${ctx}',${i})">${trash()}</button>`}</div>`).join('');
}
function addEvidence(ctx,ev){const files=[...ev.target.files];if(!files.length)return;let pending=files.length;
  files.forEach(f=>{if(f.size>MAX_EVID){toast(`"${f.name}" exceeds 2 MB and was skipped`,'warn');if(--pending===0)refreshEvid(ctx);return;}
    const rd=new FileReader();rd.onload=()=>{const item={id:uid('ev'),name:f.name,size:f.size,type:f.type,data:rd.result,by:DB.currentUserId,at:now()};
      if(ctx==='risk'){_re.evidence=_re.evidence||[];_re.evidence.push(item);}
      else if(ctx==='wi'){const w=DB.workItems.find(x=>x.id===_wiCtx);w.evidence=w.evidence||[];w.evidence.push(item);w.modified=now();w.history.push({at:now(),by:curUser().name,action:'Attached evidence: '+f.name});save();}
      if(--pending===0)refreshEvid(ctx);};rd.readAsDataURL(f);});
  ev.target.value='';
}
function removeEvidence(ctx,i){if(ctx==='risk'){_re.evidence.splice(i,1);refreshEvid('risk');}
  else if(ctx==='wi'){const w=DB.workItems.find(x=>x.id===_wiCtx);w.evidence.splice(i,1);w.modified=now();save();refreshEvid('wi');}}
function refreshEvid(ctx){if(ctx==='risk'){const el=$('#r_evid');if(el)el.innerHTML=LzStr(evidenceList(_re.evidence,'risk',false));}
  else if(ctx==='wi'){const w=DB.workItems.find(x=>x.id===_wiCtx);const el=$('#wi_evid');if(el)el.innerHTML=LzStr(evidenceList(w.evidence,'wi',!wiCanAct(w)));}}

/* ---------- work items ---------- */
let _wiCtx=null;
function newWorkItem(cid,rid){
  if(!can('createWorkItems')){toast('Your role cannot create work items','warn');return;}
  const c=DB.crcas.find(x=>x.id===cid);const r=c.risks.find(x=>x.id===rid);
  const biz=(DB.users||[]).filter(u=>u.active!==false);
  modal(`<div class="modal" onclick="event.stopPropagation()">
    <div class="modal-head"><div><h3>Create mitigation work item</h3><div class="mh-sub">${esc(c.name)} \u00b7 ${esc(r.ref)} \u00b7 ${esc(r.riskType)}</div></div><button class="x-btn" onclick="closeModal()">\u00d7</button></div>
    <div class="modal-body">
      <div class="card card-pad" style="background:var(--canvas);margin-bottom:14px"><div style="font-size:11px;color:var(--faint);font-weight:700;letter-spacing:.06em;text-transform:uppercase;margin-bottom:5px">Linked risk</div><div style="font-size:13px;color:var(--text)">${esc(r.description)}</div><div style="margin-top:8px;font-size:12px;color:var(--muted)">Residual ${ragBadge(bandCRCA(residual(r)))} \u00b7 Recommendation: ${esc(r.recommendation||'\u2014')}</div></div>
      <div class="field"><label>Work item title <span class="req">*</span></label><input type="text" id="wi_title" value="${esc('Mitigate: '+clip(r.description,70))}"></div>
      <div class="field"><label>Description / required action</label><textarea id="wi_desc" placeholder="What must be done to mitigate this risk\u2026">${esc(r.recommendation||'')}</textarea></div>
      <div class="f-row three"><div class="field"><label>Assign to <span class="req">*</span></label><select id="wi_assignee">${biz.map(u=>`<option value="${u.id}" ${u.role==='Business'?'selected':''}>${esc(u.name)} \u2014 ${esc(ROLES[u.role].short)}</option>`).join('')}</select></div>
        <div class="field"><label>Priority</label><select id="wi_prio"><option ${bandCRCA(residual(r))==='High'?'selected':''}>High</option><option ${bandCRCA(residual(r))==='Medium'?'selected':''}>Medium</option><option ${bandCRCA(residual(r))==='Low'?'selected':''}>Low</option></select></div>
        <div class="field"><label>Due date</label><input type="date" id="wi_due"></div></div>
    </div>
    <div class="modal-foot"><span style="font-size:11.5px;color:var(--faint)">Will appear in the Risk Mitigation Register</span><div style="display:flex;gap:9px"><button class="btn ghost" onclick="closeModal()">Cancel</button><button class="btn gold" onclick="saveWorkItem('${cid}','${rid}')">${flagIcon()} Create &amp; assign</button></div></div></div>`);
}
function saveWorkItem(cid,rid){const c=DB.crcas.find(x=>x.id===cid);const r=c.risks.find(x=>x.id===rid);
  const title=$('#wi_title').value.trim();if(!title){toast('Title is required','warn');return;}
  const assignee=$('#wi_assignee').value;
  const w={id:uid('w'),ref:nextWIRef(),crcaId:cid,riskId:rid,riskRef:r.ref,riskType:r.riskType,riskTitle:r.description,
    title,description:$('#wi_desc').value.trim(),assigneeId:assignee,raisedById:DB.currentUserId,
    priority:$('#wi_prio').value,dueDate:$('#wi_due').value||null,status:'open',comments:[],evidence:[],
    created:now(),modified:now(),history:[{at:now(),by:curUser().name,action:'Work item created and assigned to '+userName(assignee)+'.'}]};
  DB.workItems.push(w);save();closeModal();toast('Work item '+w.ref+' created','ok');go('mitigDetail',w.id);
}

/* ---------- Risk Mitigation Register ---------- */
let mitigFilter={status:'all',q:''};
function renderMitig(){
  const cu=curUser();const mine=isRole('Business');
  let items=(DB.workItems||[]).slice();
  if(mine) mitigFilter._scope=mitigFilter._scope||'mine';
  app().innerHTML=Lz`
  <div class="page-head"><div><div class="eyebrow">Module 03 · Mitigation Workflow</div><h1>Risk Mitigation Register</h1>
    <p>A comprehensive register of remediation work items raised from finalised assessments \u2014 routed across Business, Compliance and the MLRO / DMLRO through to closure.</p></div>
    <div class="head-actions"><button class="btn" onclick="go('home')">${back()} Home</button>${can('export')?`<button class="btn" onclick="exportExcelMitig()">${xlsIcon()} Export Excel</button>`:''}</div></div>
  ${mitigStats()}
  <div class="toolbar">
    <div class="search">${srch()}<input id="mitigQ" placeholder="Search work items, risks, assignees\u2026" value="${esc(mitigFilter.q)}" oninput="mitigFilter.q=this.value;refreshMitig()"></div>
    <select class="filter" onchange="mitigFilter.status=this.value;refreshMitig()">${['all','open','in_progress','with_compliance','pending_closure','closed'].map(s=>`<option value="${s}" ${mitigFilter.status===s?'selected':''}>${s==='all'?'All statuses':WI_STATUS[s].label}</option>`).join('')}</select>
    ${mine?`<select class="filter" onchange="mitigFilter._scope=this.value;refreshMitig()"><option value="mine" ${mitigFilter._scope==='mine'?'selected':''}>Assigned to me</option><option value="all" ${mitigFilter._scope==='all'?'selected':''}>All work items</option></select>`:''}
  </div>
  <div id="mitigTable">${mitigTable()}</div>`;
}
function mitigStats(){const w=DB.workItems||[];const open=w.filter(x=>x.status!=='closed').length;const closed=w.filter(x=>x.status==='closed').length;
  const overdue=w.filter(x=>x.status!=='closed'&&x.dueDate&&new Date(x.dueDate)<new Date()).length;
  const hi=w.filter(x=>x.status!=='closed'&&x.priority==='High').length;
  return `<div class="stat-strip"><div class="stat"><div class="sl">Total work items</div><div class="sv">${w.length}</div></div>
    <div class="stat"><div class="sl">Open</div><div class="sv" style="color:${RAGC.Medium}">${open}</div></div>
    <div class="stat"><div class="sl">High priority open</div><div class="sv" style="color:${hi?RAGC.High:RAGC.Low}">${hi}</div></div>
    <div class="stat"><div class="sl">Overdue</div><div class="sv" style="color:${overdue?RAGC.High:RAGC.Low}">${overdue}</div></div></div>`;
}
function mitigList(){const cu=curUser();let items=(DB.workItems||[]).slice().sort((a,b)=>(b.modified||'').localeCompare(a.modified||''));
  if(isRole('Business')&&mitigFilter._scope!=='all') items=items.filter(w=>w.assigneeId===cu.id);
  if(mitigFilter.status!=='all') items=items.filter(w=>w.status===mitigFilter.status);
  if(mitigFilter.q){const q=mitigFilter.q.toLowerCase();items=items.filter(w=>((w.ref+w.title+w.riskRef+w.riskType+userName(w.assigneeId)).toLowerCase().includes(q)));}
  return items;}
function refreshMitig(){const el=$('#mitigTable');if(el)el.innerHTML=LzStr(mitigTable());}
function mitigTable(){const items=mitigList();
  if(!items.length)return emptyState('No work items','Mitigation work items are created from a finalised CRCA risk and routed for action here.',can('createCRCA')?`<button class="btn" onclick="go('crca')">${arrow()} Go to CRCA Register</button>`:'');
  const rows=items.map(w=>{const over=w.status!=='closed'&&w.dueDate&&new Date(w.dueDate)<new Date();
    return `<tr onclick="go('mitigDetail','${w.id}')" style="cursor:pointer">
    <td><span class="ref-chip">${esc(w.ref)}</span></td>
    <td style="max-width:300px"><div class="cell-name" style="white-space:normal">${esc(clip(w.title,90))}</div><div class="cell-sub">${esc(w.riskRef)} \u00b7 <span class="type-chip">${esc(w.riskType||'')}</span></div></td>
    <td><span class="prio ${w.priority}">${esc(w.priority)}</span></td>
    <td><div style="font-size:12.5px;color:var(--ink)">${esc(userName(w.assigneeId))}</div><div class="cell-sub">${esc(ROLES[userRole(w.assigneeId)]?ROLES[userRole(w.assigneeId)].short:'')}</div></td>
    <td><span class="wi-status wi-${w.status}">${WI_STATUS[w.status].label}</span></td>
    <td><div class="cell-sub" style="${over?'color:var(--high);font-weight:600':''}">${w.dueDate?fmtDate(w.dueDate):'\u2014'}${over?' \u00b7 overdue':''}</div></td>
    <td class="ctr">${(w.comments||[]).length}${(w.evidence||[]).length?' \u00b7 '+clipIconMini():''}</td>
    <td><div style="display:flex;align-items:center;gap:9px;justify-content:flex-end"><span class="cell-sub">${fmtDate(w.modified)}</span>${can('manageWorkItems')?`<div class="row-actions" onclick="event.stopPropagation()"><button class="mini-btn" title="Amend" onclick="editWorkItem('${w.id}')">${pencil()}</button><button class="mini-btn" title="Reassign" onclick="wiReassign('${w.id}')">${userPlusIcon()}</button><button class="mini-btn del" title="Delete" onclick="deleteWorkItem('${w.id}')">${trash()}</button></div>`:''}</div></td></tr>`;}).join('');
  return `<div class="tbl-wrap"><table class="grid"><thead><tr><th>Ref</th><th>Work item</th><th>Priority</th><th>Assigned to</th><th>Status</th><th>Due</th><th class="ctr">Activity</th><th style="text-align:right">Updated</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

/* workflow permissions for a given work item */
function wiCanAct(w){const cu=curUser();
  if(isRole('Business')) return w.assigneeId===cu.id && (w.status==='open'||w.status==='in_progress');
  if(isRole('Compliance')) return w.status==='with_compliance'||w.status==='open'||w.status==='in_progress';
  if(can('approve')) return true; // MLRO
  return false;}
function renderWIDetail(id){
  const w=(DB.workItems||[]).find(x=>x.id===id);if(!w)return go('mitig');
  _wiCtx=id;const cu=curUser();const over=w.status!=='closed'&&w.dueDate&&new Date(w.dueDate)<new Date();
  const steps=[['Open','open'],['In progress','in_progress'],['With Compliance','with_compliance'],['Pending closure','pending_closure'],['Closed','closed']];
  const order=['open','in_progress','with_compliance','pending_closure','closed'];const ci=order.indexOf(w.status);
  const flow=steps.map((s,i)=>{const si=order.indexOf(s[1]);const cls=si<ci?'done':si===ci?'active':'';return `<div class="step ${cls}"><span class="dot">${si<ci?'\u2713':i+1}</span>${s[0]}</div>${i<steps.length-1?`<span class="bar ${si<ci?'done':''}"></span>`:''}`;}).join('');
  // actions
  let acts='';
  if(isRole('Business')&&w.assigneeId===cu.id){
    if(w.status==='open') acts+=`<button class="btn gold" onclick="wiStart('${id}')">${arrow()} Start work</button>`;
    if(w.status==='open'||w.status==='in_progress') acts+=`<button class="btn primary" onclick="wiToCompliance('${id}')">${sendIcon()} Submit to Compliance</button>`;
  }
  if(isRole('Compliance')||can('approve')){
    if(w.status==='with_compliance'){acts+=`<button class="btn" onclick="wiReturn('${id}')">${back()} Return to assignee</button>`;acts+=`<button class="btn primary" onclick="wiRecommendClosure('${id}')">${checkIcon()} Recommend closure</button>`;}
    if((w.status==='open'||w.status==='in_progress')&&isRole('Compliance')) acts+=`<button class="btn" onclick="wiReassign('${id}')">${pencil()} Reassign</button>`;
  }
  if(can('approve')){ // MLRO close authority
    if(w.status==='pending_closure'){acts+=`<button class="btn" onclick="wiReturn('${id}')">${back()} Send back</button>`;acts+=`<button class="btn gold" onclick="wiClose('${id}')">${checkIcon()} Approve closure</button>`;}
    if(w.status==='closed') acts+=`<button class="btn" onclick="wiReopen('${id}')">${unlockIcon()} Re-open</button>`;
  }
  const canComment = wiCanAct(w) || can('approve') || (isRole('Compliance'));
  app().innerHTML=Lz`
  <div class="crumb no-print"><a onclick="go('mitig')">Risk Mitigation Register</a> ${chev()} <span>${esc(w.ref)}</span></div>
  <div class="page-head"><div><div class="eyebrow">${esc(w.ref)} \u00b7 <span class="wi-status wi-${w.status}">${WI_STATUS[w.status].label}</span> \u00b7 <span class="prio ${w.priority}">${esc(w.priority)}</span></div>
    <h1 style="font-size:23px;max-width:760px">${esc(w.title)}</h1>
    <div class="kv"><div>Linked risk<b><span class="ref-chip">${esc(w.riskRef)}</span> ${esc(w.riskType||'')}</b></div><div>Assigned to<b>${esc(userName(w.assigneeId))}</b></div><div>Raised by<b>${esc(userName(w.raisedById))}</b></div><div>Due<b style="${over?'color:var(--high)':''}">${w.dueDate?fmtDate(w.dueDate):'\u2014'}${over?' \u00b7 overdue':''}</b></div></div></div>
    <div class="head-actions"><button class="btn" onclick="go('mitig')">${back()} Register</button>${w.crcaId?`<button class="btn" onclick="go('crcaDetail','${w.crcaId}')">${eyeIcon()} View assessment</button>`:''}${can('manageWorkItems')?`<button class="btn" onclick="editWorkItem('${w.id}')">${pencil()} Amend</button><button class="btn" onclick="wiReassign('${w.id}')">${userPlusIcon()} Reassign</button><button class="btn danger" onclick="deleteWorkItem('${w.id}')">${trash()} Delete</button>`:''}</div></div>
  <div class="flow no-print" style="margin-bottom:18px">${flow}</div>
  <div style="display:grid;grid-template-columns:1fr 340px;gap:22px;align-items:start">
    <div>
      <div class="card card-pad" style="margin-bottom:16px"><h3 style="font-size:15px;margin-bottom:8px">Required action</h3><div style="font-size:13.5px;color:var(--text);line-height:1.6;white-space:pre-wrap">${esc(w.description||'\u2014')}</div>
        <div class="divider"></div><div style="font-size:12px;color:var(--muted)"><b style="color:var(--ink)">Linked risk:</b> ${esc(w.riskTitle||'')}</div></div>
      <div class="card card-pad" style="margin-bottom:16px"><h3 style="font-size:15px;margin-bottom:12px">Discussion &amp; activity</h3>
        <div class="thread" id="wiThread">${commentThread(w)}</div>
        ${canComment?`<div style="margin-top:14px"><textarea id="wi_comment" placeholder="Add a comment\u2026" style="width:100%;border:1px solid var(--line);border-radius:9px;padding:10px 12px;min-height:64px;resize:vertical"></textarea>
          <div style="display:flex;justify-content:flex-end;margin-top:8px"><button class="btn gold sm" onclick="addWIComment('${id}')">${sendIcon()} Post comment</button></div></div>`:'<div style="margin-top:10px;font-size:12px;color:var(--faint)">Your role has read-only access at this stage.</div>'}</div>
    </div>
    <div>
      ${acts?`<div class="card card-pad" style="margin-bottom:16px"><div style="font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--faint);font-weight:700;margin-bottom:10px">Available actions</div><div style="display:flex;flex-direction:column;gap:9px">${acts}</div></div>`:''}
      <div class="card card-pad" style="margin-bottom:16px"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px"><div style="font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--faint);font-weight:700">Evidence &amp; documents</div></div>
        <div id="wi_evid">${evidenceList(w.evidence,'wi',!wiCanAct(w))}</div>
        ${wiCanAct(w)?`<label class="dropzone" style="margin-top:8px">${clipIconMini()} Attach document<input type="file" multiple style="display:none" onchange="addEvidence('wi',event)"></label>`:''}</div>
      <div class="card card-pad"><div style="font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--faint);font-weight:700;margin-bottom:10px">Audit trail</div>
        ${(w.history||[]).slice().reverse().map(h=>`<div class="ver-item"><div class="vdot"></div><div><div style="font-size:12.5px">${esc(h.action)}</div><div class="vmuted">${fmtDateTime(h.at)} \u00b7 ${esc(h.by||'')}</div></div></div>`).join('')||'<div style="font-size:12px;color:var(--faint)">No history.</div>'}</div>
    </div>
  </div>`;
}
function commentThread(w){if(!(w.comments||[]).length)return '<div style="font-size:12.5px;color:var(--faint)">No comments yet.</div>';
  return w.comments.map(c=>`<div class="cmt"><div class="av ${c.role||userRole(c.by)}">${esc((c.byName||userName(c.by)||'?').slice(0,1))}</div>
    <div class="bub"><div class="meta"><b>${esc(c.byName||userName(c.by))}</b> <span class="role-pill ${c.role||userRole(c.by)}" style="padding:1px 7px;font-size:10px">${esc(ROLES[c.role||userRole(c.by)]?ROLES[c.role||userRole(c.by)].short:'')}</span> <span class="t">${fmtDateTime(c.at)}</span></div><div class="body">${esc(c.text)}</div></div></div>`).join('');
}
function addWIComment(id){const w=DB.workItems.find(x=>x.id===id);const t=$('#wi_comment').value.trim();if(!t){toast('Write a comment first','warn');return;}
  w.comments=w.comments||[];w.comments.push({id:uid('cm'),by:DB.currentUserId,byName:curUser().name,role:curUser().role,at:now(),text:t});w.modified=now();save();
  $('#wiThread').innerHTML=LzStr(commentThread(w));$('#wi_comment').value='';toast('Comment posted','ok');}
function wiLog(w,action){w.history=w.history||[];w.history.push({at:now(),by:curUser().name,action});w.modified=now();}
function wiStart(id){const w=DB.workItems.find(x=>x.id===id);w.status='in_progress';wiLog(w,'Moved to In progress.');save();renderWIDetail(id);toast('Work started','ok');}
function wiToCompliance(id){const w=DB.workItems.find(x=>x.id===id);w.status='with_compliance';wiLog(w,'Submitted to Compliance for review.');save();renderWIDetail(id);toast('Sent to Compliance','ok');}
function wiReturn(id){const w=DB.workItems.find(x=>x.id===id);w.status='in_progress';wiLog(w,'Returned to assignee ('+userName(w.assigneeId)+') for further action.');save();renderWIDetail(id);toast('Returned to assignee','ok');}
function wiRecommendClosure(id){const w=DB.workItems.find(x=>x.id===id);w.status='pending_closure';wiLog(w,'Compliance recommended closure \u2014 pending MLRO / DMLRO approval.');save();renderWIDetail(id);toast('Recommended for closure','ok');}
function wiClose(id){const w=DB.workItems.find(x=>x.id===id);if(!can('approve')){toast('Only MLRO / DMLRO can close','err');return;}w.status='closed';w.closedAt=now();wiLog(w,'Closure approved by MLRO / DMLRO.');save();renderWIDetail(id);toast('Work item closed','ok');}
function wiReopen(id){const w=DB.workItems.find(x=>x.id===id);w.status='with_compliance';wiLog(w,'Re-opened by MLRO / DMLRO.');save();renderWIDetail(id);toast('Re-opened','ok');}
function wiReassign(id){const w=DB.workItems.find(x=>x.id===id);const biz=(DB.users||[]).filter(u=>u.active!==false);
  modal(`<div class="modal" style="max-width:440px" onclick="event.stopPropagation()"><div class="modal-head"><h3>Reassign work item</h3><button class="x-btn" onclick="closeModal()">\u00d7</button></div><div class="modal-body"><div class="field"><label>Assign to</label><select id="re_assignee">${biz.map(u=>`<option value="${u.id}" ${u.id===w.assigneeId?'selected':''}>${esc(u.name)} \u2014 ${esc(ROLES[u.role].short)}</option>`).join('')}</select></div><div class="hint">The work item is routed to the selected user and set to Open for their action.</div></div><div class="modal-foot"><span></span><div style="display:flex;gap:9px"><button class="btn ghost" onclick="closeModal()">Cancel</button><button class="btn gold" onclick="doReassign('${id}')">Reassign</button></div></div></div>`);}
function doReassign(id){const w=DB.workItems.find(x=>x.id===id);const a=$('#re_assignee').value;const from=userName(w.assigneeId);w.assigneeId=a;if(w.status==='closed'||w.status==='pending_closure'||w.status==='with_compliance')w.status='open';wiLog(w,'Reassigned from '+from+' to '+userName(a)+'.');save();closeModal();renderWIDetail(id);toast('Reassigned to '+userName(a),'ok');}
let _wiEdit=null;
function editWorkItem(id){const w=DB.workItems.find(x=>x.id===id);if(!can('manageWorkItems')){toast('Only MLRO / DMLRO can amend work items','warn');return;}_wiEdit=id;
  const users=(DB.users||[]).filter(u=>u.active!==false);
  modal(`<div class="modal" onclick="event.stopPropagation()">
    <div class="modal-head"><div><h3>Amend work item</h3><div class="mh-sub">${esc(w.ref)} \u00b7 ${esc(w.riskRef||'')}</div></div><button class="x-btn" onclick="closeModal()">\u00d7</button></div>
    <div class="modal-body">
      <div class="field"><label>Title <span class="req">*</span></label><input type="text" id="we_title" value="${esc(w.title)}"></div>
      <div class="field"><label>Description / required action</label><textarea id="we_desc">${esc(w.description||'')}</textarea></div>
      <div class="f-row three"><div class="field"><label>Assignee</label><select id="we_assignee">${users.map(u=>`<option value="${u.id}" ${u.id===w.assigneeId?'selected':''}>${esc(u.name)} \u2014 ${esc(ROLES[u.role].short)}</option>`).join('')}</select></div>
        <div class="field"><label>Priority</label><select id="we_prio">${['High','Medium','Low'].map(p=>`<option ${w.priority===p?'selected':''}>${p}</option>`).join('')}</select></div>
        <div class="field"><label>Due date</label><input type="date" id="we_due" value="${esc(w.dueDate||'')}"></div></div>
      <div class="field"><label>Status</label><select id="we_status">${Object.keys(WI_STATUS).map(s=>`<option value="${s}" ${w.status===s?'selected':''}>${WI_STATUS[s].label}</option>`).join('')}</select><div class="hint">As MLRO / DMLRO you may override the workflow status directly.</div></div>
    </div>
    <div class="modal-foot"><span style="font-size:11.5px;color:var(--faint)">Changes are recorded in the audit trail</span><div style="display:flex;gap:9px"><button class="btn ghost" onclick="closeModal()">Cancel</button><button class="btn gold" onclick="saveWorkItemEdit('${id}')">Save changes</button></div></div></div>`);}
function saveWorkItemEdit(id){const w=DB.workItems.find(x=>x.id===id);const title=$('#we_title').value.trim();if(!title){toast('Title is required','warn');return;}
  const newAssignee=$('#we_assignee').value, newStatus=$('#we_status').value;
  const changed=[];if(w.title!==title)changed.push('title');if(w.assigneeId!==newAssignee)changed.push('assignee \u2192 '+userName(newAssignee));if(w.priority!==$('#we_prio').value)changed.push('priority \u2192 '+$('#we_prio').value);if(w.status!==newStatus)changed.push('status \u2192 '+WI_STATUS[newStatus].label);
  w.title=title;w.description=$('#we_desc').value.trim();w.assigneeId=newAssignee;w.priority=$('#we_prio').value;w.dueDate=$('#we_due').value||null;w.status=newStatus;
  wiLog(w,'Amended by MLRO / DMLRO'+(changed.length?' ('+changed.join(', ')+')':'')+'.');save();closeModal();renderWIDetail(id);toast('Work item updated','ok');}
function deleteWorkItem(id){const w=DB.workItems.find(x=>x.id===id);if(!can('manageWorkItems')){toast('Only MLRO / DMLRO can delete work items','warn');return;}
  confirmModal('Delete work item',`Permanently delete <b>${esc(w.ref)} \u2014 ${esc(clip(w.title,60))}</b> from the Risk Mitigation Register? This cannot be undone.`,'Delete',()=>{DB.workItems=DB.workItems.filter(x=>x.id!==id);save();closeModal();go('mitig');toast('Work item deleted','ok');});}

/* ============================================================
   v3 — Excel export (heatmap fills + embedded chart images)
   ============================================================ */
/* ---- SVG chart builders (standalone, rasterisable) ---- */
function svgWrap(w,h,inner){return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}"><rect width="${w}" height="${h}" fill="#ffffff"/><style>text{font-family:Calibri,Arial,sans-serif}</style>${inner}</svg>`;}
function cDonut(parts,total,label,size){size=size||260;const R=size/2,cx=R,cy=R,th=44,rad=R-th/2-6;let a=-Math.PI/2,seg='';const tot=parts.reduce((s,p)=>s+p.v,0)||1;
  parts.forEach(p=>{const f=p.v/tot,a2=a+f*Math.PI*2;if(p.v>0){const lg=f>.5?1:0;const x1=cx+rad*Math.cos(a),y1=cy+rad*Math.sin(a),x2=cx+rad*Math.cos(a2),y2=cy+rad*Math.sin(a2);seg+=`<path d="M${x1.toFixed(2)} ${y1.toFixed(2)} A${rad} ${rad} 0 ${lg} 1 ${x2.toFixed(2)} ${y2.toFixed(2)}" fill="none" stroke="${p.color}" stroke-width="${th}"/>`;}a=a2;});
  let leg='';parts.forEach((p,i)=>{const y=size+22+i*20;leg+=`<rect x="14" y="${y-10}" width="12" height="12" rx="2" fill="${p.color}"/><text x="32" y="${y}" font-size="13" fill="#334">${p.label} \u2014 ${p.v}</text>`;});
  return svgWrap(size,size+22+parts.length*20+10,`${seg}<circle cx="${cx}" cy="${cy}" r="${rad-th/2}" fill="#fff"/><text x="${cx}" y="${cy-2}" text-anchor="middle" font-size="34" font-weight="bold" fill="#102739">${total!=null?total:tot}</text><text x="${cx}" y="${cy+18}" text-anchor="middle" font-size="10" letter-spacing="1" fill="#8493a2">${label||'TOTAL'}</text>${leg}`);}
function cBars(labels,values,colors,w,h,title){w=w||420;h=h||260;const pad=36,bw=(w-pad-20)/labels.length*0.6,gap=(w-pad-20)/labels.length;const mx=Math.max(1,...values);const base=h-40;
  let b='';labels.forEach((l,i)=>{const x=pad+i*gap+gap*0.2,bh=(values[i]/mx)*(base-20),y=base-bh,col=Array.isArray(colors)?colors[i%colors.length]:colors;
    b+=`<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${bw.toFixed(1)}" height="${Math.max(1,bh).toFixed(1)}" rx="3" fill="${col}"/><text x="${(x+bw/2).toFixed(1)}" y="${(y-6).toFixed(1)}" text-anchor="middle" font-size="12" font-weight="bold" fill="#102739">${values[i]}</text><text x="${(x+bw/2).toFixed(1)}" y="${base+16}" text-anchor="middle" font-size="11" fill="#566676">${l}</text>`;});
  return svgWrap(w,h,`${title?`<text x="${pad}" y="20" font-size="13" font-weight="bold" fill="#102739">${title}</text>`:''}<line x1="${pad}" y1="${base}" x2="${w-12}" y2="${base}" stroke="#dde5ec"/>${b}`);}
function cGroupBars(cats,series,w,h,title){w=w||440;h=h||270;const pad=40,grp=(w-pad-16)/cats.length,bw=grp*0.34;const mx=Math.max(1,...series.flatMap(s=>s.values));const base=h-42;
  let b='',leg='';cats.forEach((c,i)=>{series.forEach((s,j)=>{const x=pad+i*grp+grp*0.15+j*bw,bh=(s.values[i]/mx)*(base-22),y=base-bh;b+=`<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${(bw*0.9).toFixed(1)}" height="${Math.max(1,bh).toFixed(1)}" rx="2" fill="${s.color}"/><text x="${(x+bw*0.45).toFixed(1)}" y="${(y-5).toFixed(1)}" text-anchor="middle" font-size="11" font-weight="bold" fill="#102739">${s.values[i]}</text>`;});b+=`<text x="${(pad+i*grp+grp/2).toFixed(1)}" y="${base+16}" text-anchor="middle" font-size="11" fill="#566676">${c}</text>`;});
  series.forEach((s,j)=>{leg+=`<rect x="${pad+j*130}" y="${h-14}" width="11" height="11" rx="2" fill="${s.color}"/><text x="${pad+j*130+16}" y="${h-4}" font-size="11" fill="#566676">${s.name}</text>`;});
  return svgWrap(w,h,`${title?`<text x="${pad}" y="20" font-size="13" font-weight="bold" fill="#102739">${title}</text>`:''}<line x1="${pad}" y1="${base}" x2="${w-12}" y2="${base}" stroke="#dde5ec"/>${b}${leg}`);}
function svgToPng(svg,w,h){return new Promise((res)=>{try{if(typeof document==='undefined'||!document.createElement){return res(null);}const img=new Image();const blob=new Blob([svg],{type:'image/svg+xml;charset=utf-8'});const url=URL.createObjectURL(blob);img.onload=()=>{try{const cv=document.createElement('canvas');const s=2;cv.width=w*s;cv.height=h*s;const cx=cv.getContext('2d');cx.fillStyle='#fff';cx.fillRect(0,0,cv.width,cv.height);cx.scale(s,s);cx.drawImage(img,0,0,w,h);URL.revokeObjectURL(url);res(cv.toDataURL('image/png'));}catch(e){res(null);}};img.onerror=()=>res(null);img.src=url;}catch(e){res(null);}});}

/* ---- Excel helpers ---- */
const XLLINE={style:'thin',color:{argb:'FFD9E1EA'}};
const XLBORDER={top:XLLINE,left:XLLINE,bottom:XLLINE,right:XLLINE};
const RAGXL={Low:{fill:'FFC8E6D2',font:'FF14694B'},Medium:{fill:'FFF6E2B3',font:'FF8A5E00'},High:{fill:'FFF1C9C4',font:'FFA32A1F'}};
function xlFill(argb){return {type:'pattern',pattern:'solid',fgColor:{argb}};}
function ragCell(cell,band){cell.fill=xlFill(RAGXL[band].fill);cell.font={color:{argb:RAGXL[band].font},bold:true,name:'Calibri',size:10};cell.alignment={horizontal:'center',vertical:'middle'};cell.border=XLBORDER;}
function titleBlock(ws,title,sub,meta,span){
  ws.mergeCells(1,1,1,span);const a1=ws.getCell(1,1);a1.value=title;a1.font={name:'Calibri',size:16,bold:true,color:{argb:'FFFFFFFF'}};a1.fill=xlFill('FF102739');a1.alignment={vertical:'middle',horizontal:'left',indent:1};ws.getRow(1).height=30;
  ws.mergeCells(2,1,2,span);const a2=ws.getCell(2,1);a2.value=sub;a2.font={name:'Calibri',size:11,color:{argb:'FFBE9B47'},bold:true};a2.fill=xlFill('FF102739');a2.alignment={vertical:'middle',horizontal:'left',indent:1};ws.getRow(2).height=18;
  ws.mergeCells(3,1,3,span);const a3=ws.getCell(3,1);a3.value=meta;a3.font={name:'Calibri',size:9,color:{argb:'FF8597A6'}};a3.alignment={vertical:'middle',horizontal:'left',indent:1};ws.getRow(3).height=16;
}
function headerRow(ws,rowIdx,headers,numCols){const row=ws.getRow(rowIdx);headers.forEach((h,i)=>{const c=row.getCell(i+1);c.value=h;c.fill=xlFill('FF102739');c.font={color:{argb:'FFFFFFFF'},bold:true,size:10,name:'Calibri'};c.alignment={vertical:'middle',horizontal:(numCols&&numCols.includes(i))?'center':'left',wrapText:true};c.border=XLBORDER;});row.height=24;}
function dataCell(ws,r,ci,val,opts){const c=ws.getRow(r).getCell(ci+1);c.value=val;c.font={name:'Calibri',size:10,color:{argb:'FF13202C'}};c.alignment={vertical:'middle',horizontal:(opts&&opts.al)||'left',wrapText:!(opts&&opts.nowrap)};c.border=XLBORDER;if(opts&&opts.fill)c.fill=xlFill(opts.fill);return c;}
async function saveWB(wb,name){const buf=await wb.xlsx.writeBuffer();download(name,buf,'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');}
function nowMeta(){return `${DB.meta.institution||''}  \u00b7  Generated ${fmtDateTime(now())}  \u00b7  Strictly private & confidential`;}

/* ---- PS Excel ---- */
async function exportExcelPS(){
  if(typeof ExcelJS==='undefined'){toast('Excel engine unavailable','err');return;}
  toast('Building Excel\u2026');
  const wb=new ExcelJS.Workbook();wb.creator='Compliance Risk Assessment Universe';
  const ps=DB.products.slice();
  const cc={Low:0,Medium:0,High:0};ps.forEach(p=>cc[band03(compositeScore(p))]++);
  // ---- Summary sheet ----
  const sum=wb.addWorksheet('Summary',{views:[{showGridLines:false}]});
  titleBlock(sum,'Inherent Risk Assessment \u2014 '+(DB.meta.institution||''),'Products & Services \u00b7 Composite inherent rating',nowMeta(),4);
  sum.columns=[{width:34},{width:16},{width:16},{width:16}];
  headerRow(sum,5,['Distribution','Low','Medium','High'],[1,2,3]);
  dataCell(sum,6,0,'Products & services',{nowrap:true});['Low','Medium','High'].forEach((b,i)=>{const c=dataCell(sum,6,i+1,cc[b],{al:'center'});ragCell(c,b);});
  dataCell(sum,7,0,'Total items',{nowrap:true});dataCell(sum,7,1,ps.length,{al:'center'});
  // by model
  headerRow(sum,9,['Risk model','Items','Avg composite','High'],[1,2,3]);
  DB.models.forEach((m,i)=>{const list=ps.filter(p=>p.modelId===m.id);if(!list.length)return;const avg=list.reduce((a,p)=>a+compositeScore(p),0)/list.length;const hi=list.filter(p=>band03(compositeScore(p))==='High').length;const r=10+i;dataCell(sum,r,0,m.name);dataCell(sum,r,1,list.length,{al:'center'});const ac=dataCell(sum,r,2,fmt(avg),{al:'center'});ragCell(ac,band03(avg));dataCell(sum,r,3,hi,{al:'center'});});
  // ---- Register sheet (model-agnostic) ----
  const reg=wb.addWorksheet('Inherent Register',{views:[{state:'frozen',ySplit:5,showGridLines:false}]});
  titleBlock(reg,'Inherent Risk Register',DB.models.map(m=>m.name).join('  \u00b7  '),nowMeta(),7);
  const regHead=['Segment','Category','Product / Service','Type','Risk model','Composite','Rating'];
  headerRow(reg,5,regHead,[5,6]);
  reg.columns=[{width:16},{width:20},{width:30},{width:14},{width:30},{width:12},{width:12}];
  const ranked=ps.map(p=>({p,v:compositeScore(p)})).sort((a,b)=>b.v-a.v);
  ranked.forEach((o,ri)=>{const r=6+ri,p=o.p;dataCell(reg,r,0,p.segment);dataCell(reg,r,1,p.category);dataCell(reg,r,2,p.name);dataCell(reg,r,3,p.type,{al:'center'});dataCell(reg,r,4,productModel(p).name);
    const x=o.v;dataCell(reg,r,5,fmt(x),{al:'center'});const rc=dataCell(reg,r,6,band03(x));ragCell(rc,band03(x));});
  reg.autoFilter={from:{row:5,column:1},to:{row:5,column:regHead.length}};
  // ---- one Factor-Scores sheet per model ----
  DB.models.forEach(m=>{const list=ps.filter(p=>p.modelId===m.id);if(!m.categories.length)return;
    const nm=('Factors - '+m.name).replace(/[\\/?*\[\]:]/g,' ').slice(0,31);
    const fac=wb.addWorksheet(nm,{views:[{state:'frozen',ySplit:5,xSplit:1,showGridLines:false}]});
    titleBlock(fac,'Factor-level Scores \u2014 '+m.name,'Every factor score per product on this model (0\u20133)',nowMeta(),Math.max(4,1+m.categories.reduce((a,c)=>a+c.factors.length,0)+2));
    const fh=['Product / Service'];m.categories.forEach(c=>c.factors.forEach(f=>fh.push((f.code?f.code+' ':'')+f.label)));fh.push('Composite','Rating');
    headerRow(fac,5,fh,fh.map((_,i)=>i>0?i:null).filter(x=>x!=null));
    fac.getColumn(1).width=30;for(let i=2;i<=fh.length;i++)fac.getColumn(i).width=12;
    list.forEach((p,ri)=>{const r=6+ri;dataCell(fac,r,0,p.name);let ci=1;m.categories.forEach(c=>c.factors.forEach(f=>{dataCell(fac,r,ci++,getVal(p,c.id,f.id),{al:'center'});}));const x=compositeScore(p);dataCell(fac,r,ci++,fmt(x),{al:'center'});const rc=dataCell(fac,r,ci,band03(x));ragCell(rc,band03(x));});
  });
  // ---- Charts sheet ----
  const ch=wb.addWorksheet('Charts',{views:[{showGridLines:false}]});
  titleBlock(ch,'Inherent Risk \u2014 Charts','Composite distribution and per-model profile',nowMeta(),8);ch.getColumn(1).width=4;
  try{
    const d=await svgToPng(cDonut([{v:cc.Low,color:'#157A56',label:'Low'},{v:cc.Medium,color:'#C2860C',label:'Medium'},{v:cc.High,color:'#BA382C',label:'High'}],ps.length,'ITEMS',260),260,330);
    const mg=DB.models.map(m=>{const list=ps.filter(p=>p.modelId===m.id);return {name:m.name,avg:list.length?list.reduce((a,p)=>a+compositeScore(p),0)/list.length:0,n:list.length};}).filter(g=>g.n>0);
    const bar=await svgToPng(cBars(mg.map(g=>g.name),mg.map(g=>Math.round(g.avg*100)/100),'#1A3A57',460,260,'Average composite by risk model (0\u20133)'),460,260);
    if(d){const id1=wb.addImage({base64:d,extension:'png'});ch.addImage(id1,{tl:{col:1,row:4},ext:{width:260,height:330}});}
    if(bar){const id2=wb.addImage({base64:bar,extension:'png'});ch.addImage(id2,{tl:{col:6,row:4},ext:{width:460,height:260}});}
  }catch(e){dataCell(ch,5,1,'Charts could not be rendered in this browser; data sheets contain all figures.');}
  await saveWB(wb,'Inherent_Risk_'+(DB.meta.period||'')+'_'+stamp()+'.xlsx');toast('Excel exported','ok');
}

/* ---- CRCA Excel ---- */
async function exportExcelCRCA(id){
  if(typeof ExcelJS==='undefined'){toast('Excel engine unavailable','err');return;}
  const c=DB.crcas.find(x=>x.id===id);if(!c)return;toast('Building Excel\u2026');
  const wb=new ExcelJS.Workbook();wb.creator='CRAU';
  const inhC={Low:0,Medium:0,High:0},resC={Low:0,Medium:0,High:0};const byType={};
  c.risks.forEach(r=>{inhC[bandCRCA(inherent(r))]++;resC[bandCRCA(residual(r))]++;const t=r.riskType||'Others';byType[t]=(byType[t]||0)+1;});
  // Register sheet
  const reg=wb.addWorksheet('Risk Register',{views:[{state:'frozen',ySplit:5,showGridLines:false}]});
  titleBlock(reg,'CRCA \u2014 '+c.name,(c.scope||'')+'  \u00b7  '+(c.status==='final'?'Finalised v'+(c.version||1):'Draft')+(c.approvedByName?'  \u00b7  Approved by '+c.approvedByName:''),nowMeta(),12);
  const H=['Ref','Risk type','Risk description','L','I','Inherent','Inh. band','Control','Resid.','Resid. band','Post-rem.','Recommendation','Owner'];
  headerRow(reg,5,H,[3,4,5,6,7,8,9,10]);
  reg.columns=[{width:9},{width:13},{width:42},{width:6},{width:6},{width:11},{width:12},{width:9},{width:10},{width:12},{width:11},{width:40},{width:18}];
  c.risks.forEach((r,ri)=>{const row=6+ri,ih=inherent(r),rs=residual(r),fin=+r.finalResidual||rs;
    dataCell(reg,row,0,r.ref,{al:'center',nowrap:true});dataCell(reg,row,1,r.riskType||'');dataCell(reg,row,2,r.description);
    dataCell(reg,row,3,r.likelihood,{al:'center'});dataCell(reg,row,4,r.impact,{al:'center'});
    dataCell(reg,row,5,fmt(ih),{al:'center'});const ic=dataCell(reg,row,6,bandCRCA(ih));ragCell(ic,bandCRCA(ih));
    dataCell(reg,row,7,r.controlRating,{al:'center'});dataCell(reg,row,8,fmt(rs),{al:'center'});const rcb=dataCell(reg,row,9,bandCRCA(rs));ragCell(rcb,bandCRCA(rs));
    const pc=dataCell(reg,row,10,bandCRCA(fin));ragCell(pc,bandCRCA(fin));
    dataCell(reg,row,11,r.recommendation||'');dataCell(reg,row,12,r.owner||'');});
  reg.autoFilter={from:{row:5,column:1},to:{row:5,column:H.length}};
  // Summary sheet
  const sum=wb.addWorksheet('Summary',{views:[{showGridLines:false}]});
  titleBlock(sum,'CRCA Summary \u2014 '+c.name,'Inherent vs residual & risk-type profile',nowMeta(),4);
  sum.columns=[{width:26},{width:14},{width:14},{width:14}];
  headerRow(sum,5,['Distribution','Low','Medium','High'],[1,2,3]);
  dataCell(sum,6,0,'Inherent');['Low','Medium','High'].forEach((b,i)=>{const cell=dataCell(sum,6,i+1,inhC[b],{al:'center'});ragCell(cell,b);});
  dataCell(sum,7,0,'Residual');['Low','Medium','High'].forEach((b,i)=>{const cell=dataCell(sum,7,i+1,resC[b],{al:'center'});ragCell(cell,b);});
  headerRow(sum,9,['Risk type','Count','',''],[1]);Object.keys(byType).forEach((t,i)=>{dataCell(sum,10+i,0,t);dataCell(sum,10+i,1,byType[t],{al:'center'});});
  // Work items sheet
  const wis=(DB.workItems||[]).filter(w=>w.crcaId===c.id);
  if(wis.length){const ws=wb.addWorksheet('Work Items',{views:[{state:'frozen',ySplit:5,showGridLines:false}]});
    titleBlock(ws,'Linked Mitigation Work Items',c.name,nowMeta(),7);
    headerRow(ws,5,['Ref','Risk','Title','Assignee','Priority','Status','Due'],[4]);
    ws.columns=[{width:9},{width:9},{width:40},{width:20},{width:11},{width:16},{width:13}];
    wis.forEach((w,ri)=>{const row=6+ri;dataCell(ws,row,0,w.ref,{al:'center'});dataCell(ws,row,1,w.riskRef,{al:'center'});dataCell(ws,row,2,w.title);dataCell(ws,row,3,userName(w.assigneeId));const pc=dataCell(ws,row,4,w.priority,{al:'center'});ragCell(pc,w.priority);dataCell(ws,row,5,WI_STATUS[w.status].label);dataCell(ws,row,6,w.dueDate?fmtDate(w.dueDate):'\u2014',{al:'center'});});}
  // Charts sheet
  const ch=wb.addWorksheet('Charts',{views:[{showGridLines:false}]});titleBlock(ch,'CRCA \u2014 Charts','Inherent vs residual and risk types',nowMeta(),8);ch.getColumn(1).width=4;
  try{
    const g=await svgToPng(cGroupBars(['Low','Medium','High'],[{name:'Inherent',color:'#64748B',values:[inhC.Low,inhC.Medium,inhC.High]},{name:'Residual',color:'#BE9B47',values:[resC.Low,resC.Medium,resC.High]}],460,270,'Inherent vs residual'),460,270);
    const tks=Object.keys(byType);const tb=await svgToPng(cBars(tks,tks.map(t=>byType[t]),'#1A3A57',420,260,'Risks by type'),420,260);
    if(g){const i1=wb.addImage({base64:g,extension:'png'});ch.addImage(i1,{tl:{col:1,row:4},ext:{width:460,height:270}});}
    if(tb){const i2=wb.addImage({base64:tb,extension:'png'});ch.addImage(i2,{tl:{col:9,row:4},ext:{width:420,height:260}});}
  }catch(e){dataCell(ch,5,1,'Charts could not be rendered; data sheets contain all figures.');}
  await saveWB(wb,'CRCA_'+c.name.replace(/[^a-z0-9]+/gi,'_')+'_'+stamp()+'.xlsx');toast('Excel exported','ok');
}

/* ---- Mitigation Excel ---- */
async function exportExcelMitig(){
  if(typeof ExcelJS==='undefined'){toast('Excel engine unavailable','err');return;}
  toast('Building Excel\u2026');const wb=new ExcelJS.Workbook();wb.creator='CRAU';
  const items=(DB.workItems||[]).slice();
  const reg=wb.addWorksheet('Mitigation Register',{views:[{state:'frozen',ySplit:5,showGridLines:false}]});
  titleBlock(reg,'Risk Mitigation Register \u2014 '+(DB.meta.institution||''),'Remediation work-item workflow',nowMeta(),11);
  const H=['Ref','Linked risk','Risk type','Work item','Assignee','Raised by','Priority','Status','Due','Comments','Last updated'];
  headerRow(reg,5,H,[6,9]);
  reg.columns=[{width:9},{width:11},{width:13},{width:40},{width:20},{width:18},{width:11},{width:16},{width:13},{width:11},{width:18}];
  items.forEach((w,ri)=>{const row=6+ri;dataCell(reg,row,0,w.ref,{al:'center'});dataCell(reg,row,1,w.riskRef,{al:'center'});dataCell(reg,row,2,w.riskType||'');dataCell(reg,row,3,w.title);dataCell(reg,row,4,userName(w.assigneeId));dataCell(reg,row,5,userName(w.raisedById));const pc=dataCell(reg,row,6,w.priority,{al:'center'});ragCell(pc,w.priority);
    const sc=dataCell(reg,row,7,WI_STATUS[w.status].label);if(w.status==='closed')ragCell(sc,'Low');else if(w.status==='pending_closure'){sc.fill=xlFill('FFEAE3F5');sc.alignment={horizontal:'center'};}else ragCell(sc,'Medium');
    dataCell(reg,row,8,w.dueDate?fmtDate(w.dueDate):'\u2014',{al:'center'});dataCell(reg,row,9,(w.comments||[]).length,{al:'center'});dataCell(reg,row,10,fmtDate(w.modified));});
  reg.autoFilter={from:{row:5,column:1},to:{row:5,column:H.length}};
  // Detail sheet with comments
  const det=wb.addWorksheet('Activity Log',{views:[{showGridLines:false}]});
  titleBlock(det,'Work Item Activity Log','Comments and audit trail',nowMeta(),4);
  det.columns=[{width:10},{width:22},{width:16},{width:70}];headerRow(det,5,['Work item','By','When','Entry'],null);
  let rr=6;items.forEach(w=>{(w.history||[]).forEach(h=>{dataCell(det,rr,0,w.ref,{al:'center'});dataCell(det,rr,1,h.by||'');dataCell(det,rr,2,fmtDateTime(h.at));dataCell(det,rr,3,h.action);rr++;});
    (w.comments||[]).forEach(cm=>{dataCell(det,rr,0,w.ref,{al:'center'});dataCell(det,rr,1,(cm.byName||'')+' ('+(cm.role||'')+')');dataCell(det,rr,2,fmtDateTime(cm.at));const cell=dataCell(det,rr,3,'\uD83D\uDCAC '+cm.text);cell.fill=xlFill('FFF7F9FB');rr++;});});
  // Charts
  const stCount={};Object.keys(WI_STATUS).forEach(k=>stCount[k]=0);items.forEach(w=>stCount[w.status]++);
  const prio={High:0,Medium:0,Low:0};items.forEach(w=>prio[w.priority]=(prio[w.priority]||0)+1);
  const ch=wb.addWorksheet('Charts',{views:[{showGridLines:false}]});titleBlock(ch,'Mitigation \u2014 Charts','Status and priority profile',nowMeta(),8);ch.getColumn(1).width=4;
  try{
    const dn=await svgToPng(cDonut(Object.keys(WI_STATUS).map((k,i)=>({v:stCount[k],color:['#C2860C','#C2860C','#2B6CB0','#7C53B3','#157A56'][i],label:WI_STATUS[k].label})).filter(p=>p.v>0),items.length,'ITEMS',270),270,360);
    const pb=await svgToPng(cBars(['High','Medium','Low'],[prio.High,prio.Medium,prio.Low],['#BA382C','#C2860C','#157A56'],380,250,'Open by priority'),380,250);
    if(dn){const i1=wb.addImage({base64:dn,extension:'png'});ch.addImage(i1,{tl:{col:1,row:4},ext:{width:270,height:360}});}
    if(pb){const i2=wb.addImage({base64:pb,extension:'png'});ch.addImage(i2,{tl:{col:7,row:4},ext:{width:380,height:250}});}
  }catch(e){dataCell(ch,5,1,'Charts could not be rendered; data sheets contain all figures.');}
  await saveWB(wb,'Risk_Mitigation_Register_'+stamp()+'.xlsx');toast('Excel exported','ok');
}

/* ====================== INIT ====================== */
render();
