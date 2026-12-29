'use strict';

(function () {
  const MODULE_NAME = 'libdnstt.so';
  let installedPath = null;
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

  function installForModule(module) {
    if (module === null || module.name !== MODULE_NAME || installedPath === module.path) {
      return;
    }

    const modulePath = module.path || '';
    const underAdoptedStorage = modulePath.indexOf('/mnt/expand/') === 0;
    if (!underAdoptedStorage) {
      send({
        event: 'module_path_rejected',
        module_name: MODULE_NAME,
        reason: 'not_under_adopted_storage'
      });
      return;
    }

    installedPath = module.path;
    const base = module.base;
    const applockAtomic = base.add(0x921050);
    const keypairBranch = base.add(0x6e88b8);
    const kkTemplateCopy = base.add(0x6e88c0);

    // Hook the in-function boolean branch, not the Go NewClient entry.
    // On this exact build, w6 bit 0 is the result of scClientStaticKeypair():
    // false selects NK; true selects the alternate KK template. x0-x5 contain
    // DHKey fields and are never read or emitted.
    safeAttach('keypair_branch', keypairBranch, {
      onEnter: function () {
        branchCalls += 1;
        const available = (this.context.x6.toUInt32() & 1) === 1;
        try {
          // Only read the low byte of the AppLock atomic. Never inspect its
          // backing key, adjacent memory, or keypair buffers.
          const atomicValue = applockAtomic.readU8() & 1;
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

    // This additional observation confirms the KK copy basic block. Failure
    // to hook it does not prevent the branch observation from being used.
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
      new_client_entry_hook_skipped: true,
      keypair_branch_va: '0x6e88b8',
      keypair_branch_hook_installed: installState.keypair_branch,
      kk_template_copy_va: '0x6e88c0',
      kk_template_copy_hook_installed: installState.kk_template_copy,
      applock_atomic_va: '0x921050'
    });
  }

  // The library can be loaded lazily after the Connect button is pressed.
  // Frida's ModuleObserver reports both modules already present and later
  // dlopen events, allowing us to instrument the exact module before use.
  try {
    Process.attachModuleObserver({
      onAdded: function (module) {
        if (module.name === MODULE_NAME) {
          installForModule(module);
        }
      },
      onRemoved: function (module) {
        if (module.name === MODULE_NAME) {
          send({event: 'module_unloaded', module_name: MODULE_NAME});
        }
      }
    });
    send({event: 'module_observer_installed', module_name: MODULE_NAME});
    if (Process.findModuleByName(MODULE_NAME) === null) {
      send({event: 'module_waiting', module_name: MODULE_NAME});
    }
  } catch (error) {
    send({
      event: 'module_observer_error',
      description: String(error).slice(0, 240)
    });
    // Safe fallback for a module that was loaded before the agent attached.
    const existing = Process.findModuleByName(MODULE_NAME);
    if (existing !== null) {
      installForModule(existing);
    }
  }
})();
