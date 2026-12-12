use crate::pe::{self, Image};
use crate::stub::{self, Step};
use crate::Error;
use std::ffi::CString;
use std::mem::size_of;
use std::time::{Duration, Instant};
use windows::core::PCSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::Debug::{
    GetThreadContext, ReadProcessMemory, SetThreadContext, WriteProcessMemory, CONTEXT,
    CONTEXT_FULL_AMD64,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Module32FirstW, Module32NextW, Process32FirstW, Process32NextW,
    Thread32First, Thread32Next, MODULEENTRY32W, PROCESSENTRY32W, TH32CS_SNAPMODULE,
    TH32CS_SNAPMODULE32, TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress, LoadLibraryA};
use windows::Win32::System::Memory::{
    VirtualAllocEx, VirtualFreeEx, VirtualProtectEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE,
    PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, PAGE_PROTECTION_FLAGS,
    PAGE_READONLY, PAGE_READWRITE,
};
use windows::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, OpenThread, ResumeThread, Sleep, SuspendThread,
    PROCESS_ALL_ACCESS, THREAD_GET_CONTEXT, THREAD_QUERY_INFORMATION, THREAD_SET_CONTEXT,
    THREAD_SUSPEND_RESUME,
};
use windows::Win32::System::WindowsProgramming::QueryThreadCycleTime;

const POLL_INTERVAL: Duration = Duration::from_millis(25);
const CALL_TIMEOUT: Duration = Duration::from_secs(15);
const IMAGE_REL_BASED_DIR64: u16 = 10;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

pub struct TargetProcess {
    pid: u32,
    thread_id: u32,
    handle: HANDLE,
}

impl TargetProcess {
    pub fn attach(name: &str) -> Result<Self, Error> {
        Self::attach_pid(process_id(name).ok_or(Error::ProcessNotFound)?)
    }

    pub fn attach_pid(pid: u32) -> Result<Self, Error> {
        let handle = unsafe { OpenProcess(PROCESS_ALL_ACCESS, false, pid) }
            .map_err(|_| Error::OpenProcessFailed)?;
        let thread_id = highest_cycle_thread(pid).ok_or(Error::ThreadNotFound)?;
        Ok(Self {
            pid,
            thread_id,
            handle,
        })
    }

    pub fn pid(&self) -> u32 {
        self.pid
    }

    pub fn read_memory(&self, address: u64, output: &mut [u8]) -> Result<(), Error> {
        let mut read = 0;
        unsafe {
            ReadProcessMemory(
                self.handle,
                address as *const _,
                output.as_mut_ptr().cast(),
                output.len(),
                Some(&mut read),
            )
        }
        .map_err(|_| Error::ReadFailed)?;
        if read == output.len() {
            Ok(())
        } else {
            Err(Error::ReadFailed)
        }
    }

    pub fn map_module(&self, bytes: &[u8]) -> Result<u64, Error> {
        let image = Image::parse(bytes)?;
        let image_size = u64::from(image.image_size()?);
        let preferred_base = image.image_base()?;
        let base = self.allocate(image_size, PAGE_READWRITE)?;
        let mut tls_storage = None;

        let result = (|| {
            self.write_memory(base, &bytes[..image.header_size()])?;
            for section in image.sections() {
                let data = image.section_data(section)?;
                if !data.is_empty() {
                    self.write_memory(base + u64::from(section.virtual_address), data)?;
                }
            }

            self.apply_relocations(&image, base, base.wrapping_sub(preferred_base), bytes)?;
            self.apply_imports(&image, base, bytes)?;
            self.protect_image(&image, base)?;

            let mut steps = Vec::new();
            if let Some((rva, size)) = nonempty_directory(&image, pe::DIRECTORY_EXCEPTION) {
                steps.push(Step {
                    function: self
                        .remote_export("kernel32.dll", Symbol::Name("RtlAddFunctionTable"))?,
                    arguments: [base + u64::from(rva), u64::from(size / 12), base],
                });
            }

            if let Some((tls_rva, _)) = nonempty_directory(&image, pe::DIRECTORY_TLS) {
                let tls_page = self.allocate(0x1000, PAGE_READWRITE)?;
                let mut loader_entry = [0u8; 0x100];
                loader_entry[0x30..0x38].copy_from_slice(&base.to_le_bytes());
                self.write_memory(tls_page, &loader_entry)?;
                tls_storage = Some(tls_page);

                let tls_handler = self
                    .find_pattern(
                        "ntdll.dll",
                        &[
                            0x4c, 0x8b, 0xdc, 0, 0, 0, 0, 0x49, 0x89, 0x73, 0x18, 0x57, 0x41, 0x54,
                            0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x48, 0x81, 0xec, 0, 0x01, 0, 0,
                            0x48, 0x8b, 0x05, 0x46, 0xf6,
                        ],
                        "xxx????xxxxxxxxxxxxxxxxxxxxxxxxx",
                    )
                    .ok_or(Error::PatternNotFound)?;
                steps.push(Step {
                    function: tls_handler,
                    arguments: [tls_page, 0, 0],
                });
                self.append_tls_callbacks(
                    &image,
                    bytes,
                    preferred_base,
                    base,
                    tls_rva,
                    &mut steps,
                )?;
            }

            steps.push(Step {
                function: base + u64::from(image.entry_point_rva()?),
                arguments: [base, 1, 0],
            });
            let initialized = self.execute(&steps)?;
            if initialized == 0 {
                return Err(Error::ModuleInitializationFailed);
            }
            Ok(base)
        })();

        if result.is_err() {
            let _ = self.free(base);
            if let Some(tls_page) = tls_storage {
                let _ = self.free(tls_page);
            }
        }
        result
    }

    pub fn call_remote(
        &self,
        function: u64,
        argument0: u64,
        argument1: u64,
        argument2: u64,
    ) -> Result<u64, Error> {
        self.execute(&[Step {
            function,
            arguments: [argument0, argument1, argument2],
        }])
    }

    fn execute(&self, steps: &[Step]) -> Result<u64, Error> {
        let result_page = self.allocate(0x1000, PAGE_READWRITE)?;
        self.write_memory(result_page, &[0; 16])?;
        let thread = OwnedHandle::open_thread(self.thread_id)?;

        if unsafe { SuspendThread(thread.0) } == u32::MAX {
            let _ = self.free(result_page);
            return Err(Error::SuspendThreadFailed);
        }

        let mut context = CONTEXT {
            ContextFlags: CONTEXT_FULL_AMD64,
            ..Default::default()
        };
        let setup = (|| {
            unsafe { GetThreadContext(thread.0, &mut context) }
                .map_err(|_| Error::ThreadContextFailed)?;
            let code = stub::assemble(steps, result_page, result_page + 8, context.Rip);
            let code_size = code.len().next_multiple_of(0x1000);
            let code_page = self.allocate(code_size as u64, PAGE_EXECUTE_READWRITE)?;
            if let Err(error) = self.write_memory(code_page, &code) {
                let _ = self.free(code_page);
                return Err(error);
            }
            context.Rip = code_page;
            if unsafe { SetThreadContext(thread.0, &context) }.is_err() {
                let _ = self.free(code_page);
                return Err(Error::ThreadContextFailed);
            }
            Ok((code_page, code_size))
        })();

        let (code_page, code_size) = match setup {
            Ok(value) => value,
            Err(error) => {
                unsafe { ResumeThread(thread.0) };
                let _ = self.free(result_page);
                return Err(error);
            }
        };
        if unsafe { ResumeThread(thread.0) } == u32::MAX {
            return Err(Error::ThreadContextFailed);
        }

        let deadline = Instant::now() + CALL_TIMEOUT;
        let mut result = [0u8; 16];
        loop {
            unsafe { Sleep(POLL_INTERVAL.as_millis() as u32) };
            self.read_memory(result_page, &mut result)?;
            if u64::from_le_bytes(result[8..].try_into().unwrap()) == 1 {
                break;
            }
            if Instant::now() >= deadline {
                return Err(Error::RemoteCallTimedOut);
            }
        }

        self.wait_until_outside(&thread, code_page, code_size as u64, deadline)?;
        let value = u64::from_le_bytes(result[..8].try_into().unwrap());
        let _ = self.free(code_page);
        let _ = self.free(result_page);
        Ok(value)
    }

    fn wait_until_outside(
        &self,
        thread: &OwnedHandle,
        start: u64,
        size: u64,
        deadline: Instant,
    ) -> Result<(), Error> {
        loop {
            if unsafe { SuspendThread(thread.0) } == u32::MAX {
                return Err(Error::SuspendThreadFailed);
            }
            let mut context = CONTEXT {
                ContextFlags: CONTEXT_FULL_AMD64,
                ..Default::default()
            };
            let read = unsafe { GetThreadContext(thread.0, &mut context) };
            unsafe { ResumeThread(thread.0) };
            read.map_err(|_| Error::ThreadContextFailed)?;
            if context.Rip < start || context.Rip >= start + size {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(Error::RemoteCallTimedOut);
            }
            unsafe { Sleep(1) };
        }
    }

    fn append_tls_callbacks(
        &self,
        image: &Image<'_>,
        bytes: &[u8],
        preferred_base: u64,
        mapped_base: u64,
        tls_rva: u32,
        steps: &mut Vec<Step>,
    ) -> Result<(), Error> {
        let tls = image.rva_to_offset(tls_rva).ok_or(Error::MalformedImage)?;
        let callbacks = pe::u64_at(bytes, tls + 24).ok_or(Error::MalformedImage)?;
        if callbacks == 0 {
            return Ok(());
        }
        let callbacks_rva = callbacks
            .checked_sub(preferred_base)
            .ok_or(Error::MalformedImage)?;
        let mut offset = image
            .rva_to_offset(
                callbacks_rva
                    .try_into()
                    .map_err(|_| Error::MalformedImage)?,
            )
            .ok_or(Error::MalformedImage)?;
        loop {
            let callback = pe::u64_at(bytes, offset).ok_or(Error::MalformedImage)?;
            if callback == 0 {
                return Ok(());
            }
            let callback_rva = callback
                .checked_sub(preferred_base)
                .ok_or(Error::MalformedImage)?;
            steps.push(Step {
                function: mapped_base + callback_rva,
                arguments: [mapped_base, 1, 0],
            });
            offset = offset.checked_add(8).ok_or(Error::MalformedImage)?;
        }
    }

    fn apply_relocations(
        &self,
        image: &Image<'_>,
        mapped_base: u64,
        delta: u64,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let Some((rva, size)) = nonempty_directory(image, pe::DIRECTORY_BASERELOC) else {
            return Ok(());
        };
        let mut block = image.rva_to_offset(rva).ok_or(Error::MalformedImage)?;
        let end = block
            .checked_add(size as usize)
            .filter(|&end| end <= bytes.len())
            .ok_or(Error::MalformedImage)?;

        while block < end {
            let page = pe::u32_at(bytes, block).ok_or(Error::MalformedImage)?;
            let block_size = pe::u32_at(bytes, block + 4).ok_or(Error::MalformedImage)? as usize;
            if block_size < 8
                || block
                    .checked_add(block_size)
                    .filter(|&next| next <= end)
                    .is_none()
            {
                return Err(Error::MalformedImage);
            }
            for entry_offset in (block + 8..block + block_size).step_by(2) {
                let entry = pe::u16_at(bytes, entry_offset).ok_or(Error::MalformedImage)?;
                if entry >> 12 != IMAGE_REL_BASED_DIR64 {
                    continue;
                }
                let address = mapped_base + u64::from(page) + u64::from(entry & 0x0fff);
                let mut value = [0u8; 8];
                self.read_memory(address, &mut value)?;
                self.write_memory(
                    address,
                    &u64::from_le_bytes(value).wrapping_add(delta).to_le_bytes(),
                )?;
            }
            block += block_size;
        }
        Ok(())
    }

    fn apply_imports(
        &self,
        image: &Image<'_>,
        mapped_base: u64,
        bytes: &[u8],
    ) -> Result<(), Error> {
        let Some((rva, size)) = nonempty_directory(image, pe::DIRECTORY_IMPORT) else {
            return Ok(());
        };
        let mut descriptor = image.rva_to_offset(rva).ok_or(Error::MalformedImage)?;
        let end = descriptor
            .checked_add(size as usize)
            .filter(|&end| end <= bytes.len())
            .ok_or(Error::MalformedImage)?;

        while descriptor
            .checked_add(20)
            .filter(|&next| next <= end)
            .is_some()
        {
            let name_rva = pe::u32_at(bytes, descriptor + 12).ok_or(Error::MalformedImage)?;
            if name_rva == 0 {
                return Ok(());
            }
            let name = image
                .c_string(image.rva_to_offset(name_rva).ok_or(Error::MalformedImage)?)
                .ok_or(Error::MalformedImage)?;
            let module = std::str::from_utf8(name).map_err(|_| Error::MalformedImage)?;
            self.ensure_remote_module(module)?;

            let original = pe::u32_at(bytes, descriptor).ok_or(Error::MalformedImage)?;
            let first = pe::u32_at(bytes, descriptor + 16).ok_or(Error::MalformedImage)?;
            let mut source = if original == 0 { first } else { original };
            let mut destination = first;
            loop {
                let thunk = pe::u64_at(
                    bytes,
                    image.rva_to_offset(source).ok_or(Error::MalformedImage)?,
                )
                .ok_or(Error::MalformedImage)?;
                if thunk == 0 {
                    break;
                }
                let symbol = if thunk & (1 << 63) != 0 {
                    Symbol::Ordinal(thunk as u16)
                } else {
                    let hint_name = image
                        .rva_to_offset(thunk as u32)
                        .and_then(|offset| offset.checked_add(2))
                        .ok_or(Error::MalformedImage)?;
                    Symbol::Bytes(image.c_string(hint_name).ok_or(Error::MalformedImage)?)
                };
                let address = self.remote_export(module, symbol)?;
                self.write_memory(mapped_base + u64::from(destination), &address.to_le_bytes())?;
                source = source.checked_add(8).ok_or(Error::MalformedImage)?;
                destination = destination.checked_add(8).ok_or(Error::MalformedImage)?;
            }
            descriptor += 20;
        }
        Err(Error::MalformedImage)
    }

    fn protect_image(&self, image: &Image<'_>, base: u64) -> Result<(), Error> {
        self.protect(base, image.header_size(), PAGE_READONLY)?;
        for section in image.sections() {
            let size = section.virtual_size.max(section.raw_size) as usize;
            if size == 0 {
                continue;
            }
            let execute = section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0;
            let read = section.characteristics & IMAGE_SCN_MEM_READ != 0;
            let write = section.characteristics & IMAGE_SCN_MEM_WRITE != 0;
            let protection = match (execute, read, write) {
                (true, _, true) => PAGE_EXECUTE_READWRITE,
                (true, true, false) => PAGE_EXECUTE_READ,
                (true, false, false) => PAGE_EXECUTE,
                (false, _, true) => PAGE_READWRITE,
                (false, true, false) => PAGE_READONLY,
                _ => PAGE_NOACCESS,
            };
            self.protect(base + u64::from(section.virtual_address), size, protection)?;
        }
        Ok(())
    }

    fn ensure_remote_module(&self, name: &str) -> Result<u64, Error> {
        if let Some((base, _)) = self.remote_module_bounds(name) {
            return Ok(base);
        }
        let loader = self.remote_export("kernel32.dll", Symbol::Name("LoadLibraryA"))?;
        let name = CString::new(name).map_err(|_| Error::MalformedImage)?;
        let remote_name = self.allocate(name.as_bytes_with_nul().len() as u64, PAGE_READWRITE)?;
        let result = (|| {
            self.write_memory(remote_name, name.as_bytes_with_nul())?;
            self.call_remote(loader, remote_name, 0, 0)
        })();
        let _ = self.free(remote_name);
        let handle = result?;
        if handle == 0 {
            return Err(Error::ImportModuleMissing);
        }
        self.remote_module_bounds(name.to_str().map_err(|_| Error::MalformedImage)?)
            .map(|(base, _)| base)
            .ok_or(Error::ImportModuleMissing)
    }

    fn remote_export(&self, module: &str, symbol: Symbol<'_>) -> Result<u64, Error> {
        let module_name = CString::new(module).map_err(|_| Error::MalformedImage)?;
        let local_module = unsafe {
            GetModuleHandleA(PCSTR(module_name.as_ptr().cast()))
                .or_else(|_| LoadLibraryA(PCSTR(module_name.as_ptr().cast())))
        }
        .map_err(|_| Error::ImportModuleMissing)?;
        let address = match symbol {
            Symbol::Name(name) => {
                let name = CString::new(name).map_err(|_| Error::MalformedImage)?;
                unsafe { GetProcAddress(local_module, PCSTR(name.as_ptr().cast())) }
            }
            Symbol::Bytes(name) => {
                let name = CString::new(name).map_err(|_| Error::MalformedImage)?;
                unsafe { GetProcAddress(local_module, PCSTR(name.as_ptr().cast())) }
            }
            Symbol::Ordinal(ordinal) => unsafe {
                GetProcAddress(local_module, PCSTR(usize::from(ordinal) as *const u8))
            },
        }
        .ok_or(Error::ImportResolutionFailed)? as *const () as u64;
        let (owner, local_base) =
            local_module_containing(address).ok_or(Error::ImportResolutionFailed)?;
        let (remote_base, _) = self
            .remote_module_bounds(&owner)
            .ok_or(Error::ImportModuleMissing)?;
        Ok(remote_base
            + address
                .checked_sub(local_base)
                .ok_or(Error::ImportResolutionFailed)?)
    }

    fn remote_module_bounds(&self, name: &str) -> Option<(u64, usize)> {
        module_entries(self.pid).find_map(|entry| {
            let module_name = wide_string(&entry.szModule);
            module_name.eq_ignore_ascii_case(name).then_some((
                entry.modBaseAddr as usize as u64,
                entry.modBaseSize as usize,
            ))
        })
    }

    fn find_pattern(&self, module: &str, pattern: &[u8], mask: &str) -> Option<u64> {
        if pattern.len() != mask.len() || pattern.is_empty() {
            return None;
        }
        let (base, size) = self.remote_module_bounds(module)?;
        let mut image = vec![0; size];
        self.read_memory(base, &mut image).ok()?;
        let mask = mask.as_bytes();
        image
            .windows(pattern.len())
            .position(|window| {
                window
                    .iter()
                    .zip(pattern)
                    .zip(mask)
                    .all(|((&actual, &expected), &kind)| kind == b'?' || actual == expected)
            })
            .map(|offset| base + offset as u64)
    }

    fn allocate(&self, size: u64, protection: PAGE_PROTECTION_FLAGS) -> Result<u64, Error> {
        let address = unsafe {
            VirtualAllocEx(
                self.handle,
                None,
                size.try_into().map_err(|_| Error::AllocationFailed)?,
                MEM_COMMIT | MEM_RESERVE,
                protection,
            )
        };
        if address.is_null() {
            Err(Error::AllocationFailed)
        } else {
            Ok(address as u64)
        }
    }

    fn free(&self, address: u64) -> bool {
        unsafe { VirtualFreeEx(self.handle, address as *mut _, 0, MEM_RELEASE) }.is_ok()
    }

    fn protect(
        &self,
        address: u64,
        size: usize,
        protection: PAGE_PROTECTION_FLAGS,
    ) -> Result<(), Error> {
        let mut previous = PAGE_PROTECTION_FLAGS::default();
        unsafe {
            VirtualProtectEx(
                self.handle,
                address as *const _,
                size,
                protection,
                &mut previous,
            )
        }
        .map_err(|_| Error::ProtectionFailed)
    }

    fn write_memory(&self, address: u64, input: &[u8]) -> Result<(), Error> {
        let mut written = 0;
        unsafe {
            WriteProcessMemory(
                self.handle,
                address as *mut _,
                input.as_ptr().cast(),
                input.len(),
                Some(&mut written),
            )
        }
        .map_err(|_| Error::WriteFailed)?;
        if written == input.len() {
            Ok(())
        } else {
            Err(Error::WriteFailed)
        }
    }
}

impl Drop for TargetProcess {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

enum Symbol<'a> {
    Name(&'a str),
    Bytes(&'a [u8]),
    Ordinal(u16),
}

struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn open_thread(thread_id: u32) -> Result<Self, Error> {
        unsafe {
            OpenThread(
                THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT,
                false,
                thread_id,
            )
        }
        .map(Self)
        .map_err(|_| Error::OpenThreadFailed)
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn nonempty_directory(image: &Image<'_>, index: usize) -> Option<(u32, u32)> {
    image
        .data_directory(index)
        .filter(|&(rva, size)| rva != 0 && size != 0)
}

fn process_id(name: &str) -> Option<u32> {
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }.ok()?;
    let snapshot = OwnedHandle(snapshot);
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    unsafe { Process32FirstW(snapshot.0, &mut entry) }.ok()?;
    loop {
        if wide_string(&entry.szExeFile).eq_ignore_ascii_case(name) {
            return Some(entry.th32ProcessID);
        }
        if unsafe { Process32NextW(snapshot.0, &mut entry) }.is_err() {
            return None;
        }
    }
}

fn highest_cycle_thread(pid: u32) -> Option<u32> {
    let snapshot = OwnedHandle(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }.ok()?);
    let mut entry = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    unsafe { Thread32First(snapshot.0, &mut entry) }.ok()?;
    let mut best = None;
    loop {
        if entry.th32OwnerProcessID == pid {
            if let Ok(thread) =
                unsafe { OpenThread(THREAD_QUERY_INFORMATION, false, entry.th32ThreadID) }
            {
                let thread = OwnedHandle(thread);
                let mut cycles = 0;
                if unsafe { QueryThreadCycleTime(thread.0, &mut cycles) }.is_ok()
                    && best
                        .map(|(_, best_cycles)| cycles > best_cycles)
                        .unwrap_or(true)
                {
                    best = Some((entry.th32ThreadID, cycles));
                }
            }
        }
        if unsafe { Thread32Next(snapshot.0, &mut entry) }.is_err() {
            return best.map(|(thread_id, _)| thread_id);
        }
    }
}

fn module_entries(pid: u32) -> impl Iterator<Item = MODULEENTRY32W> {
    let snapshot =
        unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid) }.ok();
    let mut entries = Vec::new();
    if let Some(snapshot) = snapshot {
        let snapshot = OwnedHandle(snapshot);
        let mut entry = MODULEENTRY32W {
            dwSize: size_of::<MODULEENTRY32W>() as u32,
            ..Default::default()
        };
        if unsafe { Module32FirstW(snapshot.0, &mut entry) }.is_ok() {
            loop {
                entries.push(entry);
                if unsafe { Module32NextW(snapshot.0, &mut entry) }.is_err() {
                    break;
                }
            }
        }
    }
    entries.into_iter()
}

fn local_module_containing(address: u64) -> Option<(String, u64)> {
    module_entries(unsafe { GetCurrentProcessId() }).find_map(|entry| {
        let base = entry.modBaseAddr as usize as u64;
        let end = base.checked_add(entry.modBaseSize as u64)?;
        (address >= base && address < end).then(|| (wide_string(&entry.szModule), base))
    })
}

fn wide_string(buffer: &[u16]) -> String {
    let length = buffer
        .iter()
        .position(|&unit| unit == 0)
        .unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..length])
}
