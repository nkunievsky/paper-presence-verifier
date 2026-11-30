self.onmessage = async ({data}) => {
  try {
    const {verify} = await import("./verify.js?v=continuity-1");
    const result = await verify(new Uint8Array(data.pdf),JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(data.certificate)),data.trust,
      progress => self.postMessage({progress}), (data.histories||[]).map(x=>JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(x))));
    self.postMessage({result});
  } catch (err) {
    const error = err instanceof SyntaxError ? "The certificate or signed publication trailer is not valid JSON." :
      err.name === "PythonError" ? err.message.trim().split("\n").at(-1).replace(/^ValueError: /,"") :
      err instanceof TypeError ? "The certificate is incomplete or has malformed fields." : err.message;
    self.postMessage({error});
  }
};
