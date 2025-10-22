/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.bin.format.sysrof;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.StructConverter;
import ghidra.app.util.bin.StructConverterUtil;
import ghidra.app.util.importer.MessageLog;
import ghidra.program.model.data.DataType;
import ghidra.util.exception.DuplicateNameException;

public class SysRofFileHeader implements StructConverter
{
	public static final int MIN_SIZE = 32;
	private static final int MAGIC = 0x80210080;
	
	private BinaryReader reader;
	private List<SysRofModuleHeader> modules = new ArrayList<>();

	public SysRofFileHeader(ByteProvider provider) throws IOException, SysRofException {
		if (provider == null || provider.length() < MIN_SIZE)
			throw new SysRofException("Invalid SysRof: file is too small.");

		reader = new BinaryReader(provider, false/*always big endian*/);
		if (reader.peekNextInt() != MAGIC)
			throw new SysRofException("Invalid SysRof: incorrect magic value.");
		reader.readNextByteArray(MIN_SIZE);
		if ((reader.readNextByte() & 0x7f) != 0x5e)
			throw new SysRofException("Invalid SysRof: invalid end of header.");
	}

	public void parse(MessageLog log) throws IOException, SysRofException
	{
		boolean done = false;
		SysRofModuleHeader curModule = null;
		SysRofUnitHeader curUnit = null;
		SysRofSectionHeader curSection = null;
		while (reader.getPointerIndex() < reader.length() && !done)
		{
			byte b = reader.peekNextByte();
			switch (b & 0x7f)
			{
			case 0x4: // Module header
				curModule = new SysRofModuleHeader(reader);
				modules.add(curModule);
				log.appendMsg(curModule.toString());
				break;
			case 0x6: // Unit header
				curUnit = new SysRofUnitHeader(reader);
				if (curModule == null)
					throw new SysRofException("Invalid SysRof: Unit without module");
				curModule.addUnit(curUnit);
				log.appendMsg(curUnit.toString());
				break;
			case 0x8: // Section header
				if (curUnit == null)
					throw new SysRofException("Invalid SysRof: Section without unit");
				curSection = new SysRofSectionHeader(reader, curUnit.getSections().size());
				curUnit.addSection(curSection);
				log.appendMsg(curSection.toString());
				break;
			case 0xc: // Symbol reference
				if (curUnit == null)
					throw new SysRofException("Invalid SysRof: Symbol ref without unit");
				curUnit.getExtRefs().parse(reader);
				break;
			case 0x14: // Symbol definition
				if (curUnit == null)
					throw new SysRofException("Invalid SysRof: Symbol def without unit");
				curUnit.getExtDefs().parse(reader);
				break;
			case 0x1a: // Section selection
				{
					reader.readNextByte();	// code
					byte len = reader.readNextByte();
					long end = reader.getPointerIndex() + (len & 0xff) - 2;
					short uan = reader.readNextShort(); // unit appearance number
					short san = reader.readNextShort(); // section appearance number
					reader.setPointerIndex(end);
					curUnit = curModule.getUnits().get(uan);
					curSection = curUnit.getSections().get(san);
					log.appendMsg("Selected unit " + uan + " section " + san);
				}
				break;
			case 0x1c: // object data
				if (curSection == null)
					throw new SysRofException("Invalid SysRof: Object data without section");
				{
					SysRofObjectData object = new SysRofObjectData(reader);
					curSection.addObject(object);
					log.appendMsg(object.toString());
				}
				break;
			case 0x20: // relocation
				if (curSection == null)
					throw new SysRofException("Invalid SysRof: Relocation without section");
				{
					reader.readNextByte();	// code
					byte len = reader.readNextByte();
					long end = reader.getPointerIndex() + (len & 0xff) - 2;
					while (reader.getPointerIndex() + 9 <= end)
					{
						SysRofRelocation reloc = new SysRofRelocation(reader);
						curSection.addReloc(reloc);
						log.appendMsg(reloc.toString());
					}
					reader.setPointerIndex(end);
				}
				break;
			case 0x7f: // termination
				{
					reader.readNextByte();	// code
					byte len = reader.readNextByte();
					long end = reader.getPointerIndex() + (len & 0xff) - 2;
					reader.setPointerIndex(end);
					done = true;
				}
				break;
			default:
				//throw new SysRofException("Unknown section " + Byte.toString(b));
				{
					log.appendMsg("Unknown sysrof section 0x" + Integer.toHexString(b));
					reader.readNextByte();	// code
					byte len = reader.readNextByte();
					long end = reader.getPointerIndex() + (len & 0xff) - 2;
					reader.setPointerIndex(end);
				}
			}
		}
	}
	
	@Override
	public DataType toDataType() throws DuplicateNameException, IOException {
		return StructConverterUtil.toDataType(SysRofFileHeader.class);
	}

	public List<SysRofModuleHeader> getModules() {
		return modules;
	}

}
