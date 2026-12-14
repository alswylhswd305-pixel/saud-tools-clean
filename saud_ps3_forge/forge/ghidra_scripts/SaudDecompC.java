// Copyright (C) 2026 the repository owner (see NOTICE)
// SPDX-License-Identifier: AGPL-3.0-or-later
// SAUD PS3 Forge: headless C pseudocode export for a list of functions. Uses only the public Ghidra API (Apache-2.0). Read-only project use (-readOnly).
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import java.io.*;
import java.math.BigInteger;
import java.util.*;

public class SaudDecompC extends GhidraScript {
    static String esc(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c == '"') b.append("\\\""); else if (c == '\\') b.append("\\\\"); else if (c == '\n') b.append("\\n"); else if (c == '\r') {} else if (c == '\t') b.append("\\t"); else if (c < 32) b.append(' '); else b.append(c);
        }
        return b.toString();
    }
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs(); // targets.txt out.jsonl outdir
        List<String> lines = java.nio.file.Files.readAllLines(new File(args[0]).toPath());
        PrintWriter pw = new PrintWriter(new FileWriter(args[1]));
        File outdir = new File(args[2]); outdir.mkdirs();
        Register r2 = currentProgram.getRegister("r2");
        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        List<long[]> fs = new ArrayList<>();
        for (String ln : lines) {
            String[] p = ln.trim().split("\\s+");
            if (p.length < 3) continue;
            long a = Long.parseLong(p[0], 16), e = Long.parseLong(p[1], 16), toc = Long.parseLong(p[2], 16);
            fs.add(new long[]{a, e, toc});
            try { currentProgram.getProgramContext().setValue(r2, sp.getAddress(a), sp.getAddress(e - 1), BigInteger.valueOf(toc)); } catch (Exception ex) { }
        }
        long t0 = System.nanoTime();
        int tx = currentProgram.startTransaction("side-disasm");
        for (long[] f : fs) {
            Address A = sp.getAddress(f[0]);
            new DisassembleCommand(A, null, true).applyTo(currentProgram, monitor);
            if (getFunctionAt(A) == null) new CreateFunctionCmd(A).applyTo(currentProgram, monitor); else CreateFunctionCmd.fixupFunctionBody(currentProgram, getFunctionAt(A), monitor);
        }
        currentProgram.endTransaction(tx, true);
        double setupSec = (System.nanoTime() - t0) / 1e9;
        println("SETUP_SECONDS " + setupSec);
        DecompInterface di = new DecompInterface();
        di.setOptions(new DecompileOptions());
        di.toggleCCode(true); di.toggleSyntaxTree(false); di.setSimplificationStyle("decompile");
        long t1 = System.nanoTime();
        di.openProgram(currentProgram);
        println("OPEN_SECONDS " + (System.nanoTime() - t1) / 1e9);
        for (long[] f : fs) {
            Address A = sp.getAddress(f[0]);
            StringBuilder sb = new StringBuilder();
            sb.append("{\"func\":\"").append(String.format("0x%08X", f[0])).append("\",\"toc\":\"").append(String.format("0x%X", f[2])).append("\"");
            Function fn = getFunctionAt(A);
            if (fn == null) { pw.println(sb.append(",\"ok\":false,\"error\":\"no function\"}")); pw.flush(); continue; }
            long ts = System.nanoTime();
            DecompileResults res = di.decompileFunction(fn, 60, monitor);
            double sec = (System.nanoTime() - ts) / 1e9;
            boolean ok = res != null && res.decompileCompleted() && res.getDecompiledFunction() != null;
            String c = ok ? res.getDecompiledFunction().getC() : "";
            String em = res == null ? "null result" : String.valueOf(res.getErrorMessage());
            sb.append(",\"ok\":").append(ok).append(",\"timed_out\":").append(res != null && res.isTimedOut()).append(",\"seconds\":").append(String.format("%.4f", sec));
            sb.append(",\"ghidra_body_bytes\":").append(fn.getBody().getNumAddresses()).append(",\"ghidra_name\":\"").append(esc(fn.getName())).append("\"");
            sb.append(",\"error\":\"").append(esc(em)).append("\",\"c_chars\":").append(c.length()).append(",\"c\":\"").append(esc(c)).append("\"}");
            pw.println(sb); pw.flush();
            if (ok) { try (PrintWriter cw = new PrintWriter(new File(outdir, String.format("%08X.c", f[0])))) { cw.print(c); } }
        }
        di.dispose();
        pw.close();
    }
}
