export function summary(values){
  const sorted=values.toSorted((a,b)=>a-b)
  const n=sorted.length
  const percentile=p=>sorted[Math.ceil(n*p/100)-1]
  const bins={}
  for(const value of values){
    const upper=2**Math.max(0,Math.floor(Math.log2(value))+1)
    bins[upper]=(bins[upper]??0)+1
  }
  return {n,mean:sorted.reduce((a,b)=>a+b,0)/n,p95:percentile(95),p99:percentile(99),bins,values}
}

export function formatReport(report){
  const lines=[
    report.algorithm+' latency · '+report.date,
    'Node '+report.node+' · OpenSSL '+report.openssl+' · '+report.cpu,
    '100 fixtures (80 NIST + 20 local) · 95 eligible per operation',
    report.warmup+' warm-ups per series · '+report.rounds+' passes · key generation and import excluded',
    'All times in µs. Histogram bins include the lower bound. Counts use a shared scale per operation.'
  ]
  for(const [operation,{node,uuidna}] of Object.entries(report.results)){
    lines.push('',operation.toUpperCase()+' · '+node.n+' calls per implementation')
    const row=(label,a,b)=>lines.push(label.padEnd(18)+a.padStart(30)+b.padStart(30))
    row('Statistic','Node','UUIDNA')
    for(const key of ['mean','p95','p99'])row(key,node[key].toFixed(2),uuidna[key].toFixed(2))
    row('Range (µs)','Node count','UUIDNA count')
    const limits=[...Object.keys(node.bins),...Object.keys(uuidna.bins)].map(Number)
    const peak=Math.max(...Object.values(node.bins),...Object.values(uuidna.bins))
    const bar=count=>'#'.repeat(Math.ceil(20*count/peak))+' '+String(count).padStart(6)
    for(let hi=Math.min(...limits);hi<=Math.max(...limits);hi*=2){
      row((hi===1?0:hi/2)+'–'+hi,bar(node.bins[hi]??0),bar(uuidna.bins[hi]??0))
    }
  }
  return lines.join('\n')
}
