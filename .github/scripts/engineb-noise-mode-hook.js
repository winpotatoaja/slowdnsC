'use strict';

(function () {
  const MODULE_NAME = 'libdnstt.so';
  const module = Process.findModuleByName(MODULE_NAME);
  if (module === null) {
    send({event: 'hook_error', reason: 'target_module_not_found'});
    return;
  }

  const underAdoptedStorage = (module.path || '').indexOf('/mnt/expand/') === 0;
  const base = module.base;
  const applockAtomic = base.add(0x921050);
  const keypairBranch = base.add(0x6e88b8);
  const kkTemplateCopy = base.add(0x6e88c0);

  let branchCalls = 0;
  const installState = {
    keypair_branch: false,
    kk_template_copy: false
  };

  function safeAttach(name, address, callbacks, staticVa) {
    try {
      Interceptor.attach(address, callbacks);
      installState[name] = true;
      send({
        event: 'hook_install_result',
        hook: name,
        installed: true,
        static_va: staticVa,
        runtime_address: address.toString()
      });
      return true;
    } catch (error) {
      // One unsupported entry must not prevent the other independent
      // instrumentation points from being attempted.
      send({
        event: 'hook_install_error',
        hook: name,
        static_va: staticVa,
        runtime_address: address.toString(),
        description: String(error).slice(0, 240)
      });
      return false;
    }
  }

  // Hook the in-function boolean branch, not the Go NewClient entry.
  // On this exact build, w6 bit 0 is the result of scClientStaticKeypair():
  // false selects NK; true selects the alternate KK template. x0-x5 contain
  // DHKey fields and are never read or emitted.
  safeAttach('keypair_branch', keypairBranch, {
    onEnter: function () {
      branchCalls += 1;
      const available = (this.context.x6.toUInt32() & 1) === 1;
      let atomicValue = null;
      try {
        // Only read the low byte of the AppLock atomic; never inspect its
        // backing key, adjacent memory, or keypair buffers.
        atomicValue = applockAtomic.readU8() & 1;
        send({
          event: 'applock_atomic',
          value: atomicValue,
          call_index: branchCalls
        });
      } catch (_) {
        send({
          event: 'applock_atomic_read_error',
          call_index: branchCalls
        });
      }

      send({
        event: 'keypair_branch',
        available: available,
        noise_pattern: available ? 'KK' : 'NK',
        selected_template_va: available ? '0x860100' : '0x8600a0',
        call_index: branchCalls
      });
    }
  }, '0x6e88b8');

  // This additional observation confirms the KK copy basic block. Failure to
  // hook it does not prevent the branch observation above from being used.
  safeAttach('kk_template_copy', kkTemplateCopy, {
    onEnter: function () {
      send({
        event: 'kk_template_copy',
        template_va: '0x860100',
        call_index: branchCalls
      });
    }
  }, '0x6e88c0');

  send({
    event: 'hooks_installed',
    module_name: MODULE_NAME,
    module_size: module.size,
    module_under_mnt_expand: underAdoptedStorage,
    // The NewClient entry VA 0x6e8750 is deliberately not intercepted:
    // Frida 17.32.3 reports an ARM64 relocation failure at that Go prologue.
    new_client_entry_hook_skipped: true,
    keypair_branch_va: '0x6e88b8',
    keypair_branch_hook_installed: installState.keypair_branch,
    kk_template_copy_va: '0x6e88c0',
    kk_template_copy_hook_installed: installState.kk_template_copy,
    applock_atomic_va: '0x921050'
  });
})();
