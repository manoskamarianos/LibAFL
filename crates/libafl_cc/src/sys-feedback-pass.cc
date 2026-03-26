#include <stdio.h>
#include <stdlib.h>
#include <ostream>
#include "common-llvm.h"
#ifndef _WIN32
#include <unistd.h>
#include <sys/time.h>
#else
#include <io.h>
#endif
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <ctype.h>

#include <list>
#include <string>
#include <fstream>
#include <set>

#include "llvm/Config/llvm-config.h"
#include "llvm/ADT/Statistic.h"
#include "llvm/IR/IRBuilder.h"

#include "llvm/Passes/PassPlugin.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/IR/PassManager.h"

#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/DebugInfo.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Support/Debug.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/Pass.h"
#include "llvm/IR/Constants.h"

#include <iostream>

using namespace llvm;

#define MAP_SIZE EDGES_MAP_DEFAULT_SIZE

namespace {

class SyscallFeedback : public PassInfoMixin<SyscallFeedback> {
public:
  SyscallFeedback() {
  }

  PreservedAnalyses run(Module &M, ModuleAnalysisManager &MAM);

protected:
  uint32_t map_size = MAP_SIZE;

private:
  bool isLLVMIntrinsicFn(StringRef &n) {
    // Not interested in these LLVM's functions
#if LLVM_VERSION_MAJOR >= 18
    if (n.starts_with("llvm.")) {
      #else
      if (n.startswith("llvm.")) {
        #endif
        return true;
      } else {
        return false;
      }
    }
  };

}  // namespace

extern "C" ::llvm::PassPluginLibraryInfo LLVM_ATTRIBUTE_WEAK
llvmGetPassPluginInfo() {
  return {LLVM_PLUGIN_API_VERSION, "SyscallFeedbackPass", "v0.1",
    /* lambda to insert our pass into the pass pipeline. */
    [](PassBuilder &PB) {
      PB.registerOptimizerLastEPCallback(
        [](ModulePassManager &MPM, OptimizationLevel OL
#if LLVM_VERSION_MAJOR >= 20
           ,
           ThinOrFullLTOPhase Phase
#endif
           ) { MPM.addPass(SyscallFeedback()); });
    }};
}

PreservedAnalyses SyscallFeedback::run(Module &M, ModuleAnalysisManager &MAM) {
  LLVMContext   &C = M.getContext();
  auto           moduleName = M.getName();
  Type          *VoidTy = Type::getVoidTy(C);
  IntegerType   *Int8Ty = IntegerType::getInt8Ty(C);
  IntegerType   *Int32Ty = IntegerType::getInt32Ty(C);
  IntegerType   *Int64Ty = IntegerType::getInt64Ty(C);
  FunctionCallee sancovHook;
  sancovHook =
    M.getOrInsertFunction("__sanitizer_cov_trace_pc_guard", VoidTy, PointerType::get(C, 0));

  for (auto &F : M) {
    if (isIgnoreFunction(&F)) { continue; }
    if (F.size() < 1) { continue; }

    for (auto &BB : F) {
      Value *Guard = NULL;

      for (Instruction &I : BB) {
        bool instrumentThisI = false;

        if (auto *CI = dyn_cast<CallInst>(&I)) {
          // get basic blocks guard 
          if (auto *CalledF = CI->getCalledFunction()) {
            errs() << "Function Name: " << CalledF->getName() << "\n";

            if (CalledF->getName() == "__sanitizer_cov_trace_pc_guard") {
              Guard = CI->getArgOperand(0);
              continue;
            }
          }

          // check inline asm syscall
          if (CI->isInlineAsm()) {
            auto *IA = cast<InlineAsm>(CI->getCalledOperand());
            auto AsmStr = IA->getAsmString();

            if (AsmStr.contains("syscall") ||    // x86-64
                AsmStr.contains("int 0x80") ||   // x86-32
                AsmStr.contains("svc #0")) {     // ARM / ARM64
              instrumentThisI = true;
            }
          }

          // check libc wrapper
          if (auto *CalledF = CI->getCalledFunction()) {
            if (CalledF->getName() == "syscall") {
              instrumentThisI = true;
            }
          }

          if (instrumentThisI && Guard) {
            IRBuilder<> IRB(&I);
            IRB.CreateCall(sancovHook, {Guard});
          }
        }
      }
    } 
  }

  auto PA = PreservedAnalyses::all();
  return PA;
}
