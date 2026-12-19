// Copyright (C) 2026 Saud Hamad Alsuwaileh (see LICENSE and NOTICE in the repository root)
// SPDX-License-Identifier: AGPL-3.0-or-later
// Ghidra headless post-script: writes every function entry Ghidra found as CSV (entry,name,thunk) to args[0].
// Original script written against the public Ghidra scripting API.
//@category SAUD
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import java.io.PrintWriter;

public class SaudExportFunctions extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String out = args.length > 0 ? args[0] : "ghidra_functions.csv";
        PrintWriter pw = new PrintWriter(out, "UTF-8");
        pw.println("entry,name,thunk");
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext()) {
            Function f = it.next();
            if (f.isExternal()) {
                continue;
            }
            String name = f.getName().replace(",", "_");
            pw.println(Long.toHexString(f.getEntryPoint().getOffset()) + "," + name + "," + (f.isThunk() ? 1 : 0));
        }
        pw.close();
    }
}
