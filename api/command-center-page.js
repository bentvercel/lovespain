import fs from 'node:fs';
export default function handler(req,res){if(req.method!=='GET'&&req.method!=='HEAD'){res.statusCode=405;return res.end()}res.setHeader('Content-Type','text/html; charset=utf-8');res.setHeader('Cache-Control','no-store');return res.end(req.method==='HEAD'?'':fs.readFileSync(new URL('../command-center.html',import.meta.url),'utf8'))}
