fn main() {
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("icons/icon.ico");
        res.set("ProductName", "wing");
        res.set("FileDescription", "wing native proxy client");
        res.set("CompanyName", "Ethan-Wanng");
        res.set("LegalCopyright", "Copyright (C) 2026 Ethan-Wanng");
        res.set("FileVersion", "1.0.8.0");
        res.set("ProductVersion", "1.0.8");
        res.set_version_info(winresource::VersionInfo::FILEVERSION, 0x0001_0000_0008_0000);
        res.set_version_info(winresource::VersionInfo::PRODUCTVERSION, 0x0001_0000_0008_0000);
        if let Err(err) = res.compile() {
            println!("cargo:warning=winresource compile failed: {err}");
        }
    }
}
