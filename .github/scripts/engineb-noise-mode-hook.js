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
  const newClientEntry = base.add(0x6e8750);
  const keypairBranch = base.add(0x6e88b8);
  const kkTemplateCopy = base.add(0x6e88c0);

  let newClientCalls = 0;

  Interceptor.attach(newClientEntry, {
    onEnter: function () {
      newClientCalls += 1;
      let atomicValue = null;
      try {
        // Read only the low byte of the AppLock atomic. Never inspect its
        // backing key, adjacent memory, keypair return values, or registers.
        atomicValue = applockAtomic.readU8() & 1;
      } catch (_) {
        send({
          event: 'hook_error',
          reason: 'applock_atomic_read_failed',
          call_index: newClientCalls
        });
        return;
      }
      send({
        event: 'applock_atomic',
        value: atomicValue,
        call_index: newClientCalls
      });
    }
  });

  Interceptor.attach(keypairBranch, {
    onEnter: function () {
      // On this exact build, w6 bit 0 is the boolean result of
      // scClientStaticKeypair(). x0-x5 carry the DHKey fields and are never
      // read or logged here.
      const available = (this.context.x6.toUInt32() & 1) === 1;
      send({
        event: 'keypair_branch',
        available: available,
        noise_pattern: available ? 'KK' : 'NK',
        selected_template_va: available ? '0x860100' : '0x8600a0',
        call_index: newClientCalls
      });
    }
  });

  Interceptor.attach(kkTemplateCopy, {
    onEnter: function () {
      // This basic block is reached only when the keypair branch is true.
      // It copies the alternate KK config template. No template bytes or
      // key material are read.
      send({
        event: 'kk_template_copy',
        template_va: '0x860100',
        call_index: newClientCalls
      });
    }
  });

  send({
    event: 'hooks_installed',
    module_name: MODULE_NAME,
    module_size: module.size,
    module_under_mnt_expand: underAdoptedStorage,
    new_client_va: '0x6e8750',
    applock_atomic_va: '0x921050',
    keypair_branch_va: '0x6e88b8',
    kk_template_copy_va: '0x6e88c0'
  });
})();
