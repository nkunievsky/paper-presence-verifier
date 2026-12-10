self.onmessage = async ({data}) => {
  try {
    const {verify} = await import("./verify.js?v=sampled-time-v3");
    const audit = {strict:data.strict,owners:new Map(),credentials:new Map()};
    const result = await verify(new Uint8Array(data.pdf),JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(data.certificate)),data.trust,
      progress => self.postMessage({progress}), (data.histories||[]).map(x=>JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(x))),audit);
    if (data.exhaustive && result.scopedSeconds !== result.history.total) throw Error("Exhaustive timestamp evidence was required.");
    if (data.comparison?.length) {
      const [pdf,cert]=data.comparison;
      const second=await verify(new Uint8Array(pdf),JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(cert)),data.trust,
        progress=>self.postMessage({progress}),[],audit);
      if (data.exhaustive && second.scopedSeconds !== second.history.total) throw Error("Exhaustive timestamp evidence was required for the comparison.");
      result.compared={strict:audit.strict,scoped:second.scopedSeconds,total:second.history.total};
    }
    self.postMessage({result});
  } catch (err) {
    const error = err instanceof SyntaxError ? "The certificate or signed publication trailer is not valid JSON." :
      err.name === "PythonError" ? err.message.trim().split("\n").at(-1).replace(/^ValueError: /,"") :
      err instanceof TypeError ? "The certificate is incomplete or has malformed fields." : err.message;
    self.postMessage({error});
  }
};
