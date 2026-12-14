// Copyright (C) 2026 the repository owner (see NOTICE)
// SPDX-License-Identifier: AGPL-3.0-or-later
// SAUD PS3 Forge: exports Ghidra-recovered switch tables for given functions (evidence only, checked by forge/jumptables.py). Public Ghidra API (Apache-2.0).
import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import java.io.*;
import java.math.BigInteger;
import java.util.*;

public class SaudJumpTables extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        List<String> lines = java.nio.file.Files.readAllLines(new File(args[0]).toPath());
        PrintWriter pw = new PrintWriter(new FileWriter(args[1]));
        Register r2 = currentProgram.getRegister("r2");
        AddressSpace sp = currentProgram.getAddressFactory().getDefaultAddressSpace();
        List<long[]> fs = new ArrayList<>();
        for (String ln : lines) {
            String[] p = ln.trim().split("\\s+");
            if (p.length < 3) continue;
            long a = Long.parseLong(p[0], 16), e = Long.parseLong(p[1], 16), toc = Long.parseLong(p[2], 16);
            fs.add(new long[]{a, e, toc});
            try {
                currentProgram.getProgramContext().setValue(r2, sp.getAddress(a), sp.getAddress(e - 1), BigInteger.valueOf(toc));
            } catch (Exception ex) { }
        }
        for (long[] f : fs) {
            Address A = sp.getAddress(f[0]);
            new DisassembleCommand(A, null, true).applyTo(currentProgram, monitor);
            if (getFunctionAt(A) == null) new CreateFunctionCmd(A).applyTo(currentProgram, monitor); else CreateFunctionCmd.fixupFunctionBody(currentProgram, getFunctionAt(A), monitor);
        }
        for (ghidra.program.model.mem.MemoryBlock mb : currentProgram.getMemory().getBlocks()) { if (mb.isInitialized()) { println("block " + mb.getName() + " " + mb.getStart() + "-" + mb.getEnd() + " w=" + mb.isWrite()); mb.setWrite(false); } }
        DecompInterface di = new DecompInterface();
        di.setOptions(new DecompileOptions());
        di.toggleCCode(false); di.toggleSyntaxTree(true); di.setSimplificationStyle("decompile");
        di.openProgram(currentProgram);
        for (long[] f : fs) {
            Address A = sp.getAddress(f[0]);
            Function fn = getFunctionAt(A);
            StringBuilder sb = new StringBuilder();
            sb.append("{\"func\":\"").append(String.format("0x%08X", f[0])).append("\"");
            if (fn == null) { pw.println(sb.append(",\"error\":\"no function\"}")); continue; }
            DecompileResults res = di.decompileFunction(fn, 60, monitor);
            HighFunction hf = res == null ? null : res.getHighFunction();
            if (hf == null) { pw.println(sb.append(",\"error\":\"decompile failed: ").append(res == null ? "" : String.valueOf(res.getErrorMessage()).replace("\"", "'").replace("\n", " ")).append("\"}")); continue; }
            Instruction i0 = getInstructionAt(A); sb.append(",\"insn0\":\"").append(i0 == null ? "none" : i0.toString().replace("\"","")).append("\",\"ninsn\":").append(currentProgram.getListing().getInstructions(fn.getBody(), true).hasNext() ? fn.getBody().getNumAddresses()/4 : 0); String em = res.getErrorMessage(); sb.append(",\"warn\":\"").append(em == null ? "" : em.replace("\"","").replace("\n"," ").replace("\\","/")).append("\""); sb.append(",\"ghidra_body_max\":\"").append(fn.getBody().getMaxAddress()).append("\",\"tables\":[");
            JumpTable[] jts = hf.getJumpTables();
            for (int i = 0; jts != null && i < jts.length; i++) {
                JumpTable jt = jts[i];
                if (i > 0) sb.append(",");
                sb.append("{\"switch\":\"").append(jt.getSwitchAddress()).append("\",\"cases\":[");
                Address[] cs = jt.getCases();
                for (int k = 0; k < cs.length; k++) { if (k > 0) sb.append(","); sb.append("\"").append(cs[k]).append("\""); }
                sb.append("],\"labels\":[");
                Integer[] lv = jt.getLabelValues();
                for (int k = 0; lv != null && k < lv.length; k++) { if (k > 0) sb.append(","); sb.append(lv[k]); }
                sb.append("]}");
            }
            pw.println(sb.append("]}"));
            pw.flush();
        }
        di.dispose();
        pw.close();
    }
}
