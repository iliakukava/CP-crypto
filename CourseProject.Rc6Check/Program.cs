using CourseProject.Crypto;

try
{
    SelfTest.RunAll();
    Console.WriteLine("Самопроверка пройдена.");
    return 0;
}
catch (Exception exception)
{
    Console.Error.WriteLine(exception.Message);
    return 1;
}
