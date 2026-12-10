    let mut list_hash=[0;32];
    for audit in 0..AUDITS {
        let mut msg=[0;33];msg[0]=3;
        for i in 0..32 {msg[1+i]=markers[audit][i];}
        let mut node=digest(msg);
        for level in 0..6 {
            let right=((offsets[audit]>>(level as u8))&1)==1;
            let other=inner_paths[audit][level];let mut parent=[0;65];parent[0]=5;
            for j in 0..32 {
                parent[1+j]=if right {other[j]} else {node[j]};
                parent[33+j]=if right {node[j]} else {other[j]};
            }
            node=digest(parent);
        }
        if audit==0 {list_hash=node;} else {assert(list_hash==node);}
    }
