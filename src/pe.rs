use crate::Error;

pub const DIRECTORY_EXPORT: usize = 0;
pub const DIRECTORY_IMPORT: usize = 1;
pub const DIRECTORY_EXCEPTION: usize = 3;
pub const DIRECTORY_BASERELOC: usize = 5;
pub const DIRECTORY_TLS: usize = 9;

const DOS_MAGIC: u16 = 0x5a4d;
const NT_MAGIC: u32 = 0x0000_4550;
const PE32_PLUS_MAGIC: u16 = 0x20b;

pub fn u16_at(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(offset..offset.checked_add(2)?)?.try_into().ok()?,
    ))
}

pub fn u32_at(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(offset..offset.checked_add(4)?)?.try_into().ok()?,
    ))
}

pub fn u64_at(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(offset..offset.checked_add(8)?)?.try_into().ok()?,
    ))
}

#[derive(Debug, Clone, Copy)]
pub struct Section {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_offset: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct Image<'a> {
    data: &'a [u8],
    optional_offset: usize,
    optional_size: usize,
    section_offset: usize,
    section_count: usize,
    header_size: usize,
}

impl<'a> Image<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, Error> {
        if u16_at(data, 0) != Some(DOS_MAGIC) {
            return Err(Error::InvalidDosSignature);
        }
        let nt_offset = u32_at(data, 0x3c).ok_or(Error::MalformedImage)? as usize;
        if u32_at(data, nt_offset) != Some(NT_MAGIC) {
            return Err(Error::InvalidNtSignature);
        }

        let file_header = nt_offset.checked_add(4).ok_or(Error::MalformedImage)?;
        let optional_offset = file_header.checked_add(20).ok_or(Error::MalformedImage)?;
        if u16_at(data, optional_offset) != Some(PE32_PLUS_MAGIC) {
            return Err(Error::UnsupportedImage);
        }

        let section_count = u16_at(data, file_header + 2).ok_or(Error::MalformedImage)? as usize;
        let optional_size = u16_at(data, file_header + 16).ok_or(Error::MalformedImage)? as usize;
        let section_offset = optional_offset
            .checked_add(optional_size)
            .ok_or(Error::MalformedImage)?;
        let section_bytes = section_count.checked_mul(40).ok_or(Error::MalformedImage)?;
        if section_offset
            .checked_add(section_bytes)
            .filter(|&end| end <= data.len())
            .is_none()
        {
            return Err(Error::MalformedImage);
        }

        let header_size =
            u32_at(data, optional_offset + 0x3c).ok_or(Error::MalformedImage)? as usize;
        if header_size > data.len() {
            return Err(Error::MalformedImage);
        }

        Ok(Self {
            data,
            optional_offset,
            optional_size,
            section_offset,
            section_count,
            header_size,
        })
    }

    pub fn entry_point_rva(&self) -> Result<u32, Error> {
        u32_at(self.data, self.optional_offset + 0x10).ok_or(Error::MalformedImage)
    }

    pub fn image_base(&self) -> Result<u64, Error> {
        u64_at(self.data, self.optional_offset + 0x18).ok_or(Error::MalformedImage)
    }

    pub fn image_size(&self) -> Result<u32, Error> {
        u32_at(self.data, self.optional_offset + 0x38).ok_or(Error::MalformedImage)
    }

    pub fn header_size(&self) -> usize {
        self.header_size
    }

    pub fn data_directory(&self, index: usize) -> Option<(u32, u32)> {
        let count = u32_at(self.data, self.optional_offset + 0x6c)? as usize;
        if index >= count {
            return None;
        }
        let relative = 0x70usize.checked_add(index.checked_mul(8)?)?;
        if relative.checked_add(8)? > self.optional_size {
            return None;
        }
        let offset = self.optional_offset.checked_add(relative)?;
        Some((u32_at(self.data, offset)?, u32_at(self.data, offset + 4)?))
    }

    pub fn sections(&self) -> impl Iterator<Item = Section> + '_ {
        (0..self.section_count).filter_map(move |index| {
            let offset = self.section_offset + index * 40;
            let mut name = [0; 8];
            name.copy_from_slice(self.data.get(offset..offset + 8)?);
            Some(Section {
                name,
                virtual_size: u32_at(self.data, offset + 8)?,
                virtual_address: u32_at(self.data, offset + 12)?,
                raw_size: u32_at(self.data, offset + 16)?,
                raw_offset: u32_at(self.data, offset + 20)?,
                characteristics: u32_at(self.data, offset + 36)?,
            })
        })
    }

    pub fn section_data(&self, section: Section) -> Result<&'a [u8], Error> {
        if section.raw_size == 0 {
            return Ok(&[]);
        }
        let start = section.raw_offset as usize;
        let end = start
            .checked_add(section.raw_size as usize)
            .ok_or(Error::MalformedImage)?;
        self.data.get(start..end).ok_or(Error::MalformedImage)
    }

    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        if (rva as usize) < self.header_size {
            return Some(rva as usize);
        }
        for section in self.sections() {
            let span = section.virtual_size.max(section.raw_size);
            let end = section.virtual_address.checked_add(span)?;
            if rva >= section.virtual_address && rva < end {
                let delta = rva - section.virtual_address;
                if delta >= section.raw_size {
                    return None;
                }
                return (section.raw_offset as usize).checked_add(delta as usize);
            }
        }
        None
    }

    pub fn c_string(&self, offset: usize) -> Option<&'a [u8]> {
        let bytes = self.data.get(offset..)?;
        let end = bytes.iter().position(|&byte| byte == 0)?;
        Some(&bytes[..end])
    }
}

pub fn export_rva(data: &[u8], name: &str) -> Option<u32> {
    let image = Image::parse(data).ok()?;
    let (directory_rva, directory_size) = image.data_directory(DIRECTORY_EXPORT)?;
    if directory_rva == 0 || directory_size == 0 {
        return None;
    }
    let directory = image.rva_to_offset(directory_rva)?;
    let function_count = u32_at(data, directory + 0x14)? as usize;
    let name_count = u32_at(data, directory + 0x18)? as usize;
    let functions = image.rva_to_offset(u32_at(data, directory + 0x1c)?)?;
    let names = image.rva_to_offset(u32_at(data, directory + 0x20)?)?;
    let ordinals = image.rva_to_offset(u32_at(data, directory + 0x24)?)?;

    for index in 0..name_count {
        let symbol_rva = u32_at(data, names.checked_add(index.checked_mul(4)?)?)?;
        if image.c_string(image.rva_to_offset(symbol_rva)?)? != name.as_bytes() {
            continue;
        }
        let ordinal = u16_at(data, ordinals.checked_add(index.checked_mul(2)?)?)? as usize;
        if ordinal >= function_count {
            return None;
        }
        return u32_at(data, functions.checked_add(ordinal.checked_mul(4)?)?);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::Image;
    use crate::Error;

    #[test]
    fn rejects_truncated_images() {
        assert_eq!(Image::parse(&[]).unwrap_err(), Error::InvalidDosSignature);
        let mut image = vec![0; 0x40];
        image[0..2].copy_from_slice(&0x5a4du16.to_le_bytes());
        image[0x3c..0x40].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
        assert_eq!(Image::parse(&image).unwrap_err(), Error::InvalidNtSignature);
    }
}
