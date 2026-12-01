// The presenter marks commands with backticks: split on them, every second part is a command.
const COMMAND_MARK = "`";
const isCommand = (index: number): boolean => index % 2 === 1;

type CommandsProps = { readonly text: string };

export const Commands = ({ text }: CommandsProps) => text.split(COMMAND_MARK).map((part, index) => (isCommand(index) ? <code key={index}>{part}</code> : part));
