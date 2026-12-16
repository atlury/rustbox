"""Interface representations, byte streams and path modes."""
from abi import graph
from values import bodies
from graph_group import certify, check_layouts


def validate(arch, files, out):
    crates = ("rustbox_primitives",)
    check_layouts(arch, out, crates, {
        "fetch::Socket": "tuple 0",
        "fetch::Client": "Plain1 Tls1",
        "ip::Bus": "named socket seq buf",
        "ssh::Sensitive": "tuple 0",
        "ssh::client::Cipher": "named gcm iv",
        "ssh::client::Transport": "named conn sys tx rx remaining",
        "resolve::CanMode": "Existing AllButLast Missing",
    })
    names = ("lookup ids peers resolve question reverse query read write addresses addressArg fetch "
             "fetchArg fetchUrl fetchHead fetchBody field route request bytes address links linkArg "
             "linkName settings settingArg ip ipArg endpoint sockets hook immediate decode named nameArg "
             "nameValue namePart nft nftArg nftName nftField nftRow peer echo take blob generate genArg "
             "identity keygen next receive send packet expect handshake authenticate event execute "
             "execArg pinned connect path pathArg pathMode").split()
    scope = ("address addresses client connect echo endpoint fetch hook immediate ip keygen links lookup "
             "named nft peer peers pinned query_ids question resolve settings sockets ssh").split()
    files = [p for p in files if p.name.startswith("rustbox_primitives-") and "fn ip::field(" in p.read_text()]
    hits = certify(arch, out, files, "interfaces", "Interfaces", "InterfacesConstants",
                   crates, 77, names, ["pathMode"], scope)
    # Both the length guard and the cursor advance use netlink's four-byte alignment.
    for pos, sig, body in bodies(files[0].read_text()):
        if sig.startswith("fn ip::field(") or (sig.startswith("fn ip::<impl ") and ">::request(" in sig):
            calls = [s for s in graph(body).splitlines() if "::next_multiple_of(" in s]
            if len(calls) != 2 or any("const 4_usize)" not in s for s in calls):
                raise ValueError(("unexpected alignment", sig))
    return hits
