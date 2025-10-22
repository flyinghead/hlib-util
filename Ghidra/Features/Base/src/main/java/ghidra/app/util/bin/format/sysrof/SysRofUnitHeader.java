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
import ghidra.app.util.bin.StructConverter;
import ghidra.app.util.bin.StructConverterUtil;
import ghidra.program.model.data.DataType;
import ghidra.util.exception.DuplicateNameException;

public class SysRofUnitHeader implements StructConverter
{
	public static final int FORMAT_LM = 0;
	public static final int FORMAT_OM = 1;
	public static final int FORMAT_OMS_OR_LMS = 2;

	private int format;
	private short nSections;
	private short nExtRefs;
	private short nExtDefs;
	private String unitName;
	private String toolName;
	private String toolDate;
	//private String linkerName;
	//private String linkerDate;
	private boolean assemblyModule;
	
	private List<SysRofSectionHeader> sections = new ArrayList<>();
	private SysRofSymbolRefs extRefs = new SysRofSymbolRefs();
	private SysRofSymbolDefs extDefs = new SysRofSymbolDefs();

	public SysRofUnitHeader(BinaryReader reader) throws IOException, SysRofException {
		if ((reader.readNextByte() & 0x7f) != 6)
			throw new SysRofException("Internal error: invalid unit header");
		byte len = reader.readNextByte();
		long end = reader.getPointerIndex() + (len & 0xff) - 2;
		format = reader.readNextByte() & 3;
		nSections = reader.readNextShort();
		nExtRefs = reader.readNextShort();
		nExtDefs = reader.readNextShort();
		unitName = reader.readNextAsciiString(reader.readNextByte());
		toolName = reader.readNextAsciiString(reader.readNextByte());
		toolDate = reader.readNextAsciiString(12);
		//linkerName = reader.readNextAsciiString(reader.readNextByte());
		//linkerDate = reader.readNextAsciiString(12);
		reader.setPointerIndex(end);
		assemblyModule = toolName.equals("A_SH");
	}
	
	public List<SysRofSectionHeader> getSections() {
		return sections;
	}

	public void addSection(SysRofSectionHeader section) {
		sections.add(section);
	}

	public SysRofSymbolRefs getExtRefs() {
		return extRefs;
	}
	
	public SysRofSymbolDefs getExtDefs() {
		return extDefs;
	}

	@Override
	public DataType toDataType() throws DuplicateNameException, IOException {
		return StructConverterUtil.toDataType(SysRofUnitHeader.class);
	}

	@Override
	public String toString() {
		return "SysRofUnitHeader [format=" + format + ", nSections=" + nSections + ", nExtRefs=" + nExtRefs
				+ ", nExtDefs=" + nExtDefs + ", unitName=" + unitName + ", toolName=" + toolName + ", toolDate="
				+ toolDate + "]";
	}

	public boolean isAssemblyModule() {
		return assemblyModule;
	}

}
