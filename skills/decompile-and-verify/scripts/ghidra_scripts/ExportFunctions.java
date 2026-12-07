// ExportFunctions.java - Ghidra headless post-script. Plain Java, so it runs on any Ghidra with a JDK
// and needs no Python bridge (Jython vs PyGhidra differs between Ghidra versions).
// Args: <outdir> [maxFunctions (0 = all)] [decompile 1|0] [timeoutSecondsPerFunction] [retryTimeoutSeconds] [maxRetries]
// Writes: <outdir>/functions.csv, <outdir>/decompiled/<addr>_<name>.c and, LAST, <outdir>/summary.txt.
// summary.txt is the completion marker: if it is missing, the export did not finish.
//
// 0.5.0: real-world testing found the single largest function in a binary -- exactly the one most
// worth reading -- reported "timeout" at the 30-second default even though it decompiles correctly
// given more time (confirmed directly: 157s and 36s on two real binaries, both well-formed C). Rather
// than silently under-report real, decompilable functions, a second pass retries whichever functions
// timed out on the first pass, largest first, with a longer budget -- bounded by maxRetries so a
// pathological binary with many genuine timeouts can't make one export run indefinitely. retryTimeoutSeconds=0
// (or maxRetries=0) disables this and restores the old, strictly single-pass behavior.
//@category Decompile

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.symbol.SourceType;
import java.io.File;
import java.io.PrintWriter;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class ExportFunctions extends GhidraScript {

    // Names Ghidra invents when it has nothing better: local_28, iVar1, puVar3, param_2
    private static final Pattern AUTO_VAR = Pattern.compile("\\b(local_[0-9a-fA-F]+|[a-z]{1,3}Var[0-9]+|param_[0-9]+)\\b");
    private static final Pattern GOTO = Pattern.compile("\\bgoto\\b");

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            printerr("ExportFunctions: missing <outdir> argument");
            return;
        }
        File outDir = new File(args[0]);
        int maxFunctions = args.length > 1 ? Integer.parseInt(args[1]) : 0;
        boolean wantDecompile = args.length < 3 || !args[2].equals("0");
        int timeoutSec = args.length > 3 ? Integer.parseInt(args[3]) : 30;
        int retryTimeoutSec = args.length > 4 ? Integer.parseInt(args[4]) : 180;
        int maxRetries = args.length > 5 ? Integer.parseInt(args[5]) : 5;

        File decompiledDir = new File(outDir, "decompiled");
        if (!decompiledDir.exists() && !decompiledDir.mkdirs()) {
            printerr("ExportFunctions: cannot create " + decompiledDir);
            return;
        }

        DecompInterface decomp = null;
        if (wantDecompile) {
            decomp = new DecompInterface();
            if (!decomp.openProgram(currentProgram)) {
                printerr("ExportFunctions: decompiler could not open the program: " + decomp.getLastMessage());
                decomp = null; // still export the inventory
            }
        }

        int total = 0, named = 0, okCount = 0, failCount = 0;
        List<Row> rows = new ArrayList<>();
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Function f = it.next();
            if (maxFunctions > 0 && total >= maxFunctions) break;
            total++;

            Row row = new Row();
            row.function = f;
            row.isNamed = f.getSymbol().getSource() != SourceType.DEFAULT;
            if (row.isNamed) named++;

            int instructions = 0, branches = 0, calls = 0, jumps = 0;
            InstructionIterator ii = currentProgram.getListing().getInstructions(f.getBody(), true);
            while (ii.hasNext()) {
                Instruction ins = ii.next();
                instructions++;
                if (ins.getFlowType().isCall()) {
                    calls++;
                } else if (ins.getFlowType().isJump()) {
                    if (ins.getFlowType().isConditional()) branches++; else jumps++;
                }
            }
            row.instructions = instructions;
            row.branches = branches;
            row.calls = calls;
            row.jumps = jumps;

            if (decomp != null) {
                decompileInto(row, decomp, timeoutSec, outDir);
                if (row.status.equals("ok")) okCount++; else failCount++;
            } else {
                row.status = "skipped";
            }
            rows.add(row);
        }

        // Second pass: whichever functions timed out, largest first, get one retry with a longer
        // budget -- bounded by maxRetries so a binary with many genuine timeouts can't make this
        // run indefinitely. A function that times out even on the big budget keeps its "timeout"
        // status and is reported as such, same as before this existed.
        if (decomp != null && retryTimeoutSec > 0 && maxRetries > 0) {
            List<Row> timedOut = new ArrayList<>();
            for (Row r : rows) {
                if (r.status.equals("timeout")) timedOut.add(r);
            }
            timedOut.sort(Comparator.comparingInt((Row r) -> r.instructions).reversed());
            int retried = 0;
            for (Row r : timedOut) {
                if (retried >= maxRetries || monitor.isCancelled()) break;
                retried++;
                failCount--;                                    // provisionally undo the first-pass failure count
                decompileInto(r, decomp, retryTimeoutSec, outDir);
                if (r.status.equals("ok")) okCount++; else failCount++;
            }
        }

        try (PrintWriter csv = new PrintWriter(new File(outDir, "functions.csv"), "UTF-8")) {
            csv.println("address,name,named,size_bytes,instructions,branches,calls,jumps,is_thunk,"
                    + "decompile_status,c_lines,gotos,autovars,c_file");
            for (Row r : rows) {
                csv.println(field(r.function.getEntryPoint().toString()) + "," + quote(r.function.getName()) + ","
                        + r.isNamed + "," + r.function.getBody().getNumAddresses() + "," + r.instructions + ","
                        + r.branches + "," + r.calls + "," + r.jumps + "," + r.function.isThunk() + ","
                        + field(r.status) + "," + r.cLines + "," + r.gotos + "," + r.autoVars + "," + field(r.cFile));
            }
        }

        try (PrintWriter sum = new PrintWriter(new File(outDir, "summary.txt"), "UTF-8")) {
            sum.println("program=" + currentProgram.getName());
            sum.println("sha256=" + currentProgram.getExecutableSHA256());
            sum.println("format=" + currentProgram.getExecutableFormat());
            sum.println("language=" + currentProgram.getLanguageID());
            sum.println("compiler=" + currentProgram.getCompilerSpec().getCompilerSpecID());
            sum.println("image_base=" + currentProgram.getImageBase());
            sum.println("functions=" + total);
            sum.println("named_functions=" + named);
            sum.println("decompiled_ok=" + okCount);
            sum.println("decompile_timeout_seconds=" + timeoutSec);
            sum.println("decompile_failed=" + failCount);
        }
        println("ExportFunctions: " + total + " functions, " + named + " named, " + okCount + " decompiled, "
                + failCount + " failed -> " + outDir);
    }

    /** Mutable per-function record: built in the first pass, possibly updated by a retry in the second. */
    private static class Row {
        Function function;
        boolean isNamed;
        int instructions, branches, calls, jumps;
        String status = "skipped";
        String cFile = "";
        int cLines = 0, gotos = 0, autoVars = 0;
    }

    /** Attempts one decompile of row.function with the given budget, filling in row's result fields. */
    private void decompileInto(Row row, DecompInterface decomp, int timeoutSec, File outDir) {
        Function f = row.function;
        DecompileResults res = decomp.decompileFunction(f, timeoutSec, monitor);
        if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
            String c = res.getDecompiledFunction().getC();
            row.cLines = c.split("\r?\n", -1).length;
            row.gotos = count(GOTO, c);
            row.autoVars = count(AUTO_VAR, c);
            row.cFile = "decompiled/" + f.getEntryPoint().toString() + "_" + safeFileName(f.getName()) + ".c";
            try {
                Files.writeString(new File(outDir, row.cFile).toPath(), c);
                row.status = "ok";
            } catch (java.io.IOException e) {
                // one function's file must never abort the whole export
                printerr("ExportFunctions: cannot write " + row.cFile + ": " + e.getMessage());
                row.cFile = "";
                row.status = "write_failed";
            }
        } else {
            row.status = (res != null && res.isTimedOut()) ? "timeout" : "failed";
        }
    }

    /** A file-name-safe version of a function name, short enough for any file system (255 bytes is the usual limit). */
    private static String safeFileName(String name) {
        String safe = name.replaceAll("[^A-Za-z0-9_.-]", "_");
        if (safe.length() > 80) {
            safe = safe.substring(0, 80) + "_" + String.format("%08x", name.hashCode());
        }
        return safe;
    }

    /** Always-quoted CSV field (function names may contain almost anything). */
    private static String quote(String s) {
        return "\"" + s.replace("\"", "\"\"") + "\"";
    }

    /** CSV field, quoted only when it has to be. */
    private static String field(String s) {
        return (s.indexOf(',') >= 0 || s.indexOf('"') >= 0 || s.indexOf('\n') >= 0 || s.indexOf('\r') >= 0) ? quote(s) : s;
    }

    private static int count(Pattern p, String s) {
        Matcher m = p.matcher(s);
        int n = 0;
        while (m.find()) n++;
        return n;
    }
}
